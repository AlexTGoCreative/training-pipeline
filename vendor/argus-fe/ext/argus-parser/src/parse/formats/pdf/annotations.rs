//! PDF annotation extractor.
//!
//! Iterates every page's annotation array (`/Annots`), resolves each `Annot`
//! object, and extracts metadata from the annotation dictionary.
//!
//! # No extra parse
//! Receives the shared `PdfFile` from `pdf_collector` — never calls
//! `FileOptions::load()` itself.
//!
//! # Deduplication
//! An annotation can theoretically be referenced from multiple pages.
//! A `HashSet` of seen object IDs ensures each indirect annotation is
//! reported exactly once.  Inline (direct) annotations are always collected.
//!
//! # Limit
//! At most `MAX_ANNOTATIONS` entries are extracted.  When the limit is hit
//! an error is recorded in `error_collector` and extraction stops.

use std::collections::HashSet;

use pdf::object::{Annot, PagesNode};
use pdf::primitive::Primitive;

use crate::types::pdf::annotation::AnnotationInfo;
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};
use super::shared::{PdfFile, SharedPage};

/// Hard cap on the number of annotations extracted.
const MAX_ANNOTATIONS: usize = 500;

/// Extract metadata for every annotation found across all pages of the PDF.
///
/// Returns an empty `Vec` when `file` is `None` (upstream parse failed) or
/// when the PDF contains no annotations.
pub fn extract_annotations_info(
    file: Option<&PdfFile<'_>>,
    pages: &[SharedPage],
    error_collector: &mut ErrorCollector,
) -> Vec<AnnotationInfo> {
    let (annotations, truncated) = collect_component_part(
        BinaryComponent::PDFAnnotations,
        error_collector,
        || Some(extract_annotations_impl(file?, pages)),
    )
    .unwrap_or_default();

    if truncated {
        // format! is fine here — truncation is a one-time event, not a hot path.
        // This also keeps the number in sync with MAX_ANNOTATIONS automatically.
        error_collector.add_warning(
            format!("PDF contains more than {MAX_ANNOTATIONS} annotations; extraction stopped at the limit"),
            None,
        );
    }

    annotations
}

/// Core implementation.
///
/// Returns `(annotations, truncated)` where `truncated` is `true` when
/// `MAX_ANNOTATIONS` was reached before all annotations were processed.
fn extract_annotations_impl(file: &PdfFile<'_>, pages: &[SharedPage]) -> (Vec<AnnotationInfo>, bool) {
    // Pre-allocate conservatively; grows on demand for annotation-heavy PDFs.
    let mut annotations: Vec<AnnotationInfo> = Vec::with_capacity(16);
    // Track indirect object IDs already emitted — deduplicates shared annot objects.
    let mut seen: HashSet<u32> = HashSet::with_capacity(16);
    let mut truncated = false;

    // Resolver created once, shared across all page/annot iterations.
    let resolver = file.resolver();

    // `pages` is the pre-collected slice from pdf_collector — no B-tree walk here.
    'pages: for (page_idx, page_rc) in pages.iter().enumerate() {
        // Each entry is guaranteed to be a Leaf by collect_pages_single_pass.
        let page = match &**page_rc {
            PagesNode::Leaf(p) => p,
            _ => continue,
        };
        // Resolve the Lazy<Vec<MaybeRef<Annot>>> for this page.
        // Returns a MaybeRef<Vec<...>> which derefs to the Vec.
        let annot_list = match page.annotations.load(&resolver) {
            Ok(list) => list,
            Err(_) => continue,
        };

        // page_number is 1-indexed.
        let page_number = (page_idx + 1) as u32;

        for maybe_annot in annot_list.iter() {
            if annotations.len() >= MAX_ANNOTATIONS {
                truncated = true;
                break 'pages;
            }

            // Extract the object ID if this is an indirect (referenced) annotation.
            // Direct (inline) annotations have no persistent object ID.
            let obj_id: Option<u32> = maybe_annot
                .as_ref()
                .map(|r| r.get_inner().id as u32);

            // Skip indirect annotations already seen on a previous page.
            if let Some(id) = obj_id {
                if !seen.insert(id) {
                    continue;
                }
            }

            // Dereference the MaybeRef<Annot> to get &Annot.
            let annot: &Annot = maybe_annot;

            annotations.push(build_annotation_info(annot, page_number));
        }
    }

    (annotations, truncated)
}

/// Build an `AnnotationInfo` from a resolved `&Annot`.
///
/// Kept separate from the loop body to keep `extract_annotations_impl` readable.
#[inline]
fn build_annotation_info(annot: &Annot, page_number: u32) -> AnnotationInfo {
    AnnotationInfo {
        page_number: Some(page_number),

        // subtype is a Name (Arc<str>); map well-known values to &'static str —
        // zero allocation for every annotation whose subtype is in the PDF spec.
        subtype: subtype_name(annot.subtype.as_str()),

        // Rect: [left, bottom, right, top] — direct f32 copy, no allocation.
        rect: annot.rect.map(|r| [r.left, r.bottom, r.right, r.top]),

        // Contents: decode PdfString to String via lossy conversion
        // (handles PDFDocEncoding and UTF-16BE automatically).
        // One allocation, no intermediate buffer.
        contents: annot
            .contents
            .as_ref()
            .map(|s| s.to_string_lossy()),

        // Flags: report only when non-zero (0 is the spec default).
        flags: if annot.annot_flags != 0 {
            Some(annot.annot_flags)
        } else {
            None
        },

        // Action type: read /A dictionary's /S (subtype) key.
        // Map well-known action names to &'static str — zero allocation
        // for all standard PDF actions.
        action: extract_action_type(&annot.other),

        // Destination: report the named dest string when /Dest is a Name
        // or String primitive.  Explicit page-dest arrays are too verbose
        // to serialise here.
        destination: extract_destination(&annot.other),
    }
}

/// Extract the action type name from the annotation's /A dictionary entry.
///
/// Returns a `&'static str` for all standard PDF action types; `None` for
/// absent or unrecognised action types.  No allocation for standard types.
fn extract_action_type(other: &pdf::primitive::Dictionary) -> Option<&'static str> {
    // /A must be a dictionary; get it as a Primitive then read its /S key.
    let action_prim = other.get("A")?;

    // Resolve inline dict or reference — we only care about the /S name so
    // we use the raw Primitive rather than constructing an Action object,
    // which would require a Resolve and could decompress object streams.
    let dict = match action_prim {
        Primitive::Dictionary(d) => d,
        // Ignore References and other primitives — a valid /A must be a dict.
        _ => return None,
    };

    let s = dict.get("S")?.as_name().ok()?;
    Some(action_type_name(s))
}

/// Extract a named destination string from the annotation's /Dest entry.
///
/// Only named destinations (Name or String primitives) are reported.
/// Explicit page-destination arrays are silently ignored.
fn extract_destination(other: &pdf::primitive::Dictionary) -> Option<String> {
    let dest_prim = other.get("Dest")?;
    match dest_prim {
        // Named destination: /Dest /SomeName or /Dest (some string)
        Primitive::Name(name) => Some(name.as_str().to_owned()),
        Primitive::String(pdf_str) => Some(pdf_str.to_string_lossy()),
        // Explicit page-destination array — too verbose, skip.
        _ => None,
    }
}

/// Map a PDF annotation subtype name to a `&'static str`.
///
/// Returns `None` for subtype names not in the ISO 32000 standard.
/// No allocation — all names are compile-time constants.
#[inline]
fn subtype_name(s: &str) -> Option<&'static str> {
    match s {
        "Text"          => Some("Text"),
        "Link"          => Some("Link"),
        "FreeText"      => Some("FreeText"),
        "Line"          => Some("Line"),
        "Square"        => Some("Square"),
        "Circle"        => Some("Circle"),
        "Polygon"       => Some("Polygon"),
        "PolyLine"      => Some("PolyLine"),
        "Highlight"     => Some("Highlight"),
        "Underline"     => Some("Underline"),
        "Squiggly"      => Some("Squiggly"),
        "StrikeOut"     => Some("StrikeOut"),
        "Stamp"         => Some("Stamp"),
        "Caret"         => Some("Caret"),
        "Ink"           => Some("Ink"),
        "Popup"         => Some("Popup"),
        "FileAttachment"=> Some("FileAttachment"),
        "Sound"         => Some("Sound"),
        "Movie"         => Some("Movie"),
        "Widget"        => Some("Widget"),
        "Screen"        => Some("Screen"),
        "PrinterMark"   => Some("PrinterMark"),
        "TrapNet"       => Some("TrapNet"),
        "Watermark"     => Some("Watermark"),
        "3D"            => Some("3D"),
        "Redact"        => Some("Redact"),
        _               => None,
    }
}

/// Map a PDF action /S subtype name to a `&'static str`.
///
/// Returns `"Other"` for unrecognised action type names rather than `None`,
/// so the presence of an action is always reflected in the output.
/// No allocation for all standard action types.
#[inline]
fn action_type_name(s: &str) -> &'static str {
    match s {
        "GoTo"          => "GoTo",
        "GoToR"         => "GoToR",
        "GoToE"         => "GoToE",
        "Launch"        => "Launch",
        "Thread"        => "Thread",
        "URI"           => "URI",
        "Sound"         => "Sound",
        "Movie"         => "Movie",
        "Hide"          => "Hide",
        "Named"         => "Named",
        "SubmitForm"    => "SubmitForm",
        "ResetForm"     => "ResetForm",
        "ImportData"    => "ImportData",
        "JavaScript"    => "JavaScript",
        "SetOCGState"   => "SetOCGState",
        "Rendition"     => "Rendition",
        "Trans"         => "Trans",
        "GoTo3DView"    => "GoTo3DView",
        _               => "Other",
    }
}
