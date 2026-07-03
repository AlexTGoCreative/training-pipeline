//! PDF structure extractor
//!
//! Extracts document structure from a parsed PDF file:
//! catalog metadata, page tree, per-page details (resources, annotations),
//! bookmarks and named destinations.

use pdf::object::{Ref, Resolve, OutlineItem, PagesNode};

use crate::types::pdf::structure::{
    BookmarkInfo, CatalogInfo, PageDetail, PageResources, PagesInfo, StructureInfo,
};
use crate::parse::errors::{BinaryComponent, ErrorCollector, collect_component_part};
use super::shared::{PdfFile, SharedPage};

/// Maximum total bookmark items extracted (all levels combined).
const MAX_BOOKMARKS: usize = 500;
/// Maximum depth of the bookmark tree traversal.
const MAX_BOOKMARK_DEPTH: usize = 8;


// ── Public entry point ──────────────────────────────────────────────────────

/// Extract PDF document structure information.
///
/// Returns a default (empty) `StructureInfo` when `pdf_file` is `None` or
/// whenever the extraction panics (panic is recorded in `error_collector`).
pub fn extract_structure_info(
    pdf_file: Option<&PdfFile<'_>>,
    pages: &[SharedPage],
    error_collector: &mut ErrorCollector,
) -> StructureInfo {
    let Some(pdf) = pdf_file else {
        return StructureInfo::default();
    };

    collect_component_part(BinaryComponent::PDFStructure, error_collector, || {
        Some(extract_structure_impl(pdf, pages))
    })
    .unwrap_or_default()
}

// ── Top-level impl ──────────────────────────────────────────────────────────

fn extract_structure_impl(pdf: &PdfFile<'_>, pages: &[SharedPage]) -> StructureInfo {
    let catalog = pdf.get_root();

    let catalog_info = extract_catalog_info(catalog);
    let pages_info = extract_pages_info(pdf, pages);

    let bookmarks = catalog.outlines.as_ref().map_or_else(Vec::new, |outlines| {
        let resolver = pdf.resolver();
        let mut count: usize = 0;
        collect_bookmarks(outlines.first, &resolver, 0, &mut count)
    });

    StructureInfo {
        catalog: catalog_info,
        pages: pages_info,
        bookmarks: if bookmarks.is_empty() { None } else { Some(bookmarks) },
        named_destinations: None,
    }
}

// ── Catalog ─────────────────────────────────────────────────────────────────

fn extract_catalog_info(catalog: &pdf::object::Catalog) -> CatalogInfo {
    CatalogInfo {
        version: catalog.version.as_ref().map(|n| n.as_str().to_owned()),
        open_action: None,
        additional_actions: None,
    }
}

// ── Pages ───────────────────────────────────────────────────────────────────

fn extract_pages_info(pdf: &PdfFile<'_>, pages: &[SharedPage]) -> PagesInfo {
    let total = pdf.num_pages();
    let mut page_details = Vec::with_capacity(pages.len());

    // `pages` is the pre-collected slice from pdf_collector — no B-tree walk here.
    for page_rc in pages.iter() {
        // Each entry is guaranteed to be a Leaf by collect_pages_single_pass.
        let page = match &**page_rc {
            PagesNode::Leaf(p) => p,
            _ => continue,
        };
        let media_box = page
            .media_box()
            .ok()
            .map(|r| [r.left, r.bottom, r.right, r.top]);
        let crop_box = page
            .crop_box()
            .ok()
            .map(|r| [r.left, r.bottom, r.right, r.top]);

        let resources = extract_page_resources(page);

        page_details.push(PageDetail {
            media_box,
            crop_box,
            rotate: Some(page.rotate),
            resources,
        });
    }

    // Collect the direct children of the root Pages node.
    // Each kid is a Ref<PagesNode>; its PlainRef.id is the PDF object number.
    let kids: Vec<u32> = pdf
        .get_root()
        .pages
        .kids
        .iter()
        .filter_map(|kid| u32::try_from(kid.get_inner().id).ok())
        .collect();

    PagesInfo {
        count: Some(total),
        kids: if kids.is_empty() { None } else { Some(kids) },
        page_details: if page_details.is_empty() { None } else { Some(page_details) },
    }
}

// ── Page resources ──────────────────────────────────────────────────────────

fn extract_page_resources(page: &pdf::object::Page) -> PageResources {
    let resources = match page.resources() {
        Ok(r) => &**r,
        Err(_) => return PageResources::default(),
    };

    let fonts: Vec<String> = resources
        .fonts
        .keys()
        .map(|n| n.as_str().to_owned())
        .collect();

    let xobjects: Vec<String> = resources.xobjects.keys().map(|n| n.as_str().to_owned()).collect();

    let ext_gstate: Vec<String> = resources
        .graphics_states
        .keys()
        .map(|n| n.as_str().to_owned())
        .collect();

    let patterns: Vec<String> = resources
        .pattern
        .keys()
        .map(|n| n.as_str().to_owned())
        .collect();

    PageResources {
        fonts: if fonts.is_empty() { None } else { Some(fonts) },
        xobjects: if xobjects.is_empty() { None } else { Some(xobjects) },
        ext_gstate: if ext_gstate.is_empty() { None } else { Some(ext_gstate) },
        patterns: if patterns.is_empty() { None } else { Some(patterns) },
    }
}

// ── Bookmarks ────────────────────────────────────────────────────────────────

fn collect_bookmarks<R: Resolve>(
    first: Option<Ref<OutlineItem>>,
    resolver: &R,
    depth: usize,
    total_count: &mut usize,
) -> Vec<BookmarkInfo> {
    if depth > MAX_BOOKMARK_DEPTH || *total_count >= MAX_BOOKMARKS {
        return Vec::new();
    }

    let mut items = Vec::new();
    let mut current = first;

    while let Some(item_ref) = current {
        if *total_count >= MAX_BOOKMARKS {
            break;
        }
        *total_count += 1;

        let item_rc = match resolver.get(item_ref) {
            Ok(rc) => rc,
            Err(_) => break,
        };
        let item = &*item_rc;

        // Recurse into children only when the item has sub-entries.
        let children = if item.first.is_some() {
            let ch = collect_bookmarks(item.first, resolver, depth + 1, total_count);
            if ch.is_empty() { None } else { Some(ch) }
        } else {
            None
        };

        items.push(BookmarkInfo {
            children,
        });

        current = item.next;
    }

    items
}


