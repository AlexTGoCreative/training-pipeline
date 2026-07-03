//! PDF collector module
//!
//! Aggregates all PDF analysis modules into a single [`PDFData`] result.
//!

use std::time::Instant;

use pdf::file::{FileOptions, ScanItem};
use pdf::object::{PagesNode, Ref, Resolve};
use pdf::primitive::Primitive;

use crate::types::pdf::FileInfoPDF;
use crate::types::general::embedded_objects::{EmbeddedObjects, Hyperlink};
use crate::parse::errors::ErrorCollector;
use crate::parse::file_accessor::FileAccessor;
use crate::diagnostics::profiling::{ProfilingData, record_stage};
use super::shared::{PdfFile, SharedPage, ScannedObject, ScanBucket, MAX_SHARED_PAGES};
use super::{annotations, document, xref, trailer, fonts, images, actions, metadata, structure, objects, hyperlinks};

/// Return value of [`collect_pdf_info`].
pub struct PdfCollectorOutput {
    pub file_info: FileInfoPDF,
    /// Populated only when `features.embedded_objects` is enabled.
    pub embedded_objects: Option<EmbeddedObjects>,
}

/// Walk the PDF page tree in DFS pre-order using a **single** `StorageResolver`,
/// collecting up to `MAX_SHARED_PAGES` leaf pages.
///
/// Each intermediate `PagesNode::Tree` node is resolved and parsed exactly
/// once.  This is O(tree_nodes) versus the O(N × tree_depth) cost of calling
/// `File::get_page(n)` N times.
fn collect_pages_single_pass(file: &PdfFile<'_>) -> Vec<SharedPage> {
    let resolver = file.resolver();
    let mut pages: Vec<SharedPage> = Vec::with_capacity(MAX_SHARED_PAGES);
    let mut visited: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut stack: Vec<Ref<PagesNode>> = file
        .get_root()
        .pages
        .kids
        .iter()
        .rev()
        .copied()
        .collect();

    while let Some(node_ref) = stack.pop() {
        if pages.len() >= MAX_SHARED_PAGES {
            break;
        }
        let obj_id = node_ref.get_inner().id as u32;
        if !visited.insert(obj_id) {
            // Already visited — circular reference in the page tree, skip.
            continue;
        }
        let node_rc: SharedPage = match resolver.get(node_ref) {
            Ok(rc) => rc,
            Err(_) => continue,
        };
        match &*node_rc {
            PagesNode::Leaf(_) => pages.push(node_rc),
            PagesNode::Tree(tree) => {
                for &kid in tree.kids.iter().rev() {
                    stack.push(kid);
                }
            }
        }
    }
    pages
}

/// Maximum number of raw objects consumed by a single combined scan.
/// pdf-rs `File::scan()` is a literal byte-scan of every indirect object in
/// the raw PDF body (before the xref section).  Pathological files can have
/// hundreds of thousands of annotation dicts, form-field objects, page
/// content streams, etc. — each requiring a full tokeniser parse.  Capping
/// here bounds worst-case scan time at the cost of missing objects past the
/// limit (acceptable: per-category caps already discard most objects anyway).
const MAX_SCAN_OBJECTS: usize = 20_000;

/// Cap on items collected for `objects::extract_objects_info`.
/// Limits memory usage for the pre-scanned object bucket passed to objects.rs.
const MAX_OBJECT_ITEMS: usize = 10_000;

/// Perform a single sequential pass over the raw PDF body, routing each object
/// into one of four pre-filtered buckets.
///
/// | Bucket         | Filter                                  | Consumer  |
/// |----------------|-----------------------------------------|-----------|
/// | `font_items`   | dict with `/Type = /Font`               | fonts     |
/// | `image_items`  | stream with `/Subtype = /Image`         | images    |
/// | `action_items` | dict with `/Subtype` or `/T` (non-Font) | actions   |
/// | `object_items` | all streams + all dicts                 | objects   |
///
/// Fonts have a `/Subtype` entry (e.g. `Type1`) but are routed exclusively to
/// `font_items` — they never carry `/A` or `/AA` action keys.
///
/// `object_items` is filled by cloning every stream and dictionary primitive
/// before it is moved into one of the other buckets.  Stream clones are O(1)
/// (pdf-rs wraps stream bodies in `Arc<[u8]>`); dict clones are O(dict_size).
fn do_combined_scan(file: &PdfFile<'_>) -> ScanBucket {
    let mut font_items:   Vec<ScannedObject> = Vec::new();
    let mut image_items:  Vec<ScannedObject> = Vec::new();
    let mut action_items: Vec<ScannedObject> = Vec::new();
    let mut object_items: Vec<ScannedObject> = Vec::new();
    let mut scanned = 0usize;

    for result in file.scan() {
        scanned += 1;
        // Hard cap: stop parsing raw objects beyond MAX_SCAN_OBJECTS to
        // bound worst-case time on files with huge numbers of plain objects.
        if scanned > MAX_SCAN_OBJECTS {
            break;
        }
        // Soft cap: once every bucket has hit its downstream consumer's limit
        // there is nothing useful left to collect — stop early.
        // (Limits mirror the per-category caps in fonts.rs / images.rs / actions.rs)
        if font_items.len() >= 2_000
            && image_items.len() >= 200
            && action_items.len() >= 200
            && object_items.len() >= MAX_OBJECT_ITEMS
        {
            break;
        }
        let (plain_ref, primitive) = match result {
            Ok(ScanItem::Object(r, p)) => (r, p),
            _ => continue,
        };
        // Clone every stream and dict into object_items BEFORE moving primitive
        // into one of the other buckets below.  This lets objects.rs classify
        // all raw scan output without a second file.scan() call.
        // Stream clone = O(1) (Arc pointer bump); dict clone = O(keys+values).
        if object_items.len() < MAX_OBJECT_ITEMS
            && matches!(&primitive, Primitive::Stream(_) | Primitive::Dictionary(_))
        {
            object_items.push((plain_ref, primitive.clone()));
        }
        // Classify via a shared borrow first, then move into the chosen bucket.
        let is_image  = matches!(&primitive, Primitive::Stream(s)
            if matches!(s.info.get("Subtype"), Some(Primitive::Name(n)) if n == "Image"));
        let is_font   = matches!(&primitive, Primitive::Dictionary(d)
            if matches!(d.get("Type"), Some(Primitive::Name(n)) if n == "Font"));
        let is_action = !is_font && matches!(&primitive, Primitive::Dictionary(d)
            if d.get("Subtype").is_some() || d.get("T").is_some());

        if is_image       { image_items.push((plain_ref, primitive)); }
        else if is_font   { font_items.push((plain_ref, primitive)); }
        else if is_action { action_items.push((plain_ref, primitive)); }
        // else: irrelevant — discard
    }

    ScanBucket { font_items, image_items, action_items, object_items }
}

/// Collect all PDF information from the memory-mapped file data.
///
/// The file is parsed **once** via `FileOptions::cached().load()` and the
/// result is shared as `Option<&PdfFile<'_>>` to every extractor.  No
/// extractor below should ever call `FileOptions::load()` itself.
pub fn collect_pdf_info(
    accessor: &FileAccessor,
    common_data: &mut crate::types::general::common::CommonData,
    error_collector: &mut ErrorCollector,
    profiling: &mut ProfilingData,
) -> PdfCollectorOutput {
    let config = accessor.config();
    common_data.file_type = Some("PDF");

    let mut result = FileInfoPDF::default();
    let mut embedded_objects: Option<EmbeddedObjects> = None;

    if config.features.parse_structure {
        // Zero-copy borrow of the memory-mapped file bytes.
        let pdf_data = accessor.mmap().data();

        // ── Magic bytes guard ────────────────────────────────────────────────
        // The PDF spec (ISO 32000 §7.5.2) requires "%PDF-" to appear within
        // the first 1024 bytes — not necessarily at offset 0.  Some tools
        // prepend binary content or comments before the marker.
        // Reject files with no "%PDF-" in the preamble rather than letting
        // pdf-rs silently return empty results for a non-PDF (e.g. a ZIP).
        let preamble = &pdf_data[..pdf_data.len().min(1024)];
        if preamble.windows(5).all(|w| w != b"%PDF-") {
            common_data.is_valid_file_type = Some(false);
            error_collector.add_parsing_failed(
                "Not a PDF file: no %PDF- header found in first 1024 bytes".into(),
                None,
            );
            return PdfCollectorOutput { file_info: result, embedded_objects: None };
        }

        // ── Single shared parse ──────────────────────────────────────────────
        // FileOptions::cached().load() runs locate_startxref() +
        // read_xref_table_and_trailer() exactly once.  The resulting File holds
        // an ObjectCache + StreamCache (both Arc<SyncCache>) so that compressed
        // object streams (ObjStm) are decompressed only once per stream and
        // shared across all subsequent resolver.get() calls.
        let pdf_start = Instant::now();
        let pdf_file: Option<PdfFile<'_>> = FileOptions::cached().load(pdf_data).ok();
        profiling.structure_parse_us = Some(record_stage(pdf_start));

        // ── PageLoad + Scan in parallel ──────────────────────────────────────
        // Both passes only need a shared &PdfFile.  CachedFile<&[u8]> is Sync
        // (its caches are Arc<SyncCache> with Mutex internals), so both can
        // safely hold a &PdfFile concurrently from separate threads.
        // PageLoad = DFS page-tree walk via resolver.get().
        // Scan     = sequential byte tokenisation of every raw object.
        // They touch disjoint internal state, so wallclock time ≈ max(both).
        let ((shared_pages, _page_us), (scan_bucket, _scan_us)) =
            std::thread::scope(|scope| {
                let page_handle = scope.spawn(|| {
                    let start = Instant::now();
                    let pages = pdf_file.as_ref()
                        .map(collect_pages_single_pass)
                        .unwrap_or_default();
                    (pages, record_stage(start))
                });
                // Run Scan on the current thread while PageLoad runs in the
                // spawned thread — they execute concurrently.
                let start = Instant::now();
                let bucket = pdf_file.as_ref()
                    .map(do_combined_scan)
                    .unwrap_or_default();
                let scan_us = record_stage(start);
                let (pages, page_us) = page_handle.join().unwrap_or_default();
                ((pages, page_us), (bucket, scan_us))
            });
        #[cfg(feature = "diagnostics")] {
            profiling.add_component("PageLoad", _page_us);
            profiling.add_component("Scan", _scan_us);
        }
        let ScanBucket { font_items, image_items, action_items, object_items } = scan_bucket;

        // ── Extractors ───────────────────────────────────────────────────────
        // Pass `pdf_file.as_ref()` to every extractor that needs high-level
        // object access (trailer fields, object resolution, page tree, etc.).
        //
        // xref is the exception: it needs raw per-entry byte offsets which are
        // in a private field of File; it calls read_xref_table_and_trailer()
        // directly.  See shared.rs for a full explanation.
        let xref = profiling.time_component("xref", || {
            xref::extract_xref_info(pdf_data, error_collector)
        });

        // Hyperlinks borrows action_items — must run before actions (which moves them).
        let max_hyperlinks = config.features.embedded_objects.max_hyperlinks;
        let extracted_hyperlinks = profiling.time_component("hyperlinks", || {
            hyperlinks::extract_hyperlinks(pdf_file.as_ref(), &shared_pages, &action_items, max_hyperlinks)
        });

        let actions = profiling.time_component("actions", || {
            actions::extract_actions_info(pdf_file.as_ref(), action_items, error_collector)
        });
        let trailer = profiling.time_component("trailer", || {
            trailer::extract_trailer(pdf_file.as_ref(), error_collector)
        });
        let fonts = profiling.time_component("fonts", || {
            fonts::extract_fonts(pdf_file.as_ref(), font_items, error_collector)
        });
        let images = profiling.time_component("images", || {
            images::extract_images_info(pdf_file.as_ref(), image_items, error_collector)
        });
        let document = profiling.time_component("document", || {
            document::extract_document_info(pdf_data, pdf_file.as_ref(), error_collector)
        });
        let structure = profiling.time_component("structure", || {
            structure::extract_structure_info(pdf_file.as_ref(), &shared_pages, error_collector)
        });
        let objects = profiling.time_component("objects", || {
            objects::extract_objects_info(object_items, error_collector)
        });
        let annotations = profiling.time_component("annotations", || {
            annotations::extract_annotations_info(pdf_file.as_ref(), &shared_pages, error_collector)
        });

        common_data.is_valid_file_type = Some(xref.total_size > 0);

        let metadata = profiling.time_component("metadata", || {
            metadata::extract_metadata(pdf_file.as_ref(), pdf_data, error_collector).unwrap_or_default()
        });

        embedded_objects = if extracted_hyperlinks.is_empty() {
            None
        } else {
            Some(EmbeddedObjects {
                hyperlinks: Some(
                    extracted_hyperlinks
                        .into_iter()
                        .map(|h| Hyperlink { url: h.url })
                        .collect()
                ),
            })
        };

        result.pdf = Some(crate::types::pdf::pdf_result::PDFData {
            document,
            metadata,
            xref,
            structure,
            annotations: if annotations.is_empty() { None } else { Some(annotations) },
            actions: if actions.is_empty() { None } else { Some(actions) },
            trailer,
            fonts: if fonts.is_empty() { None } else { Some(fonts) },
            images: if images.is_empty() { None } else { Some(images) },
            objects,
        });
    }

    PdfCollectorOutput { file_info: result, embedded_objects }
}


