//! PDF document structure feature extraction (category = "structure")
//!
//! Covers catalog info, pages info, and bookmarks/named-destinations.

use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::stats;

// ── Bookmark helpers ──

fn count_bookmarks_total(bookmarks: &[argus_parser::types::pdf::structure::BookmarkInfo]) -> usize {
    bookmarks.iter().fold(0, |acc, bm| {
        acc + 1 + bm.children.as_deref().map_or(0, count_bookmarks_total)
    })
}

fn max_bookmark_depth(
    bookmarks: &[argus_parser::types::pdf::structure::BookmarkInfo],
    current_depth: usize,
) -> usize {
    bookmarks.iter().fold(current_depth, |deepest, bm| {
        if let Some(children) = bm.children.as_deref() {
            if !children.is_empty() {
                let child_depth = max_bookmark_depth(children, current_depth + 1);
                deepest.max(child_depth)
            } else {
                deepest
            }
        } else {
            deepest
        }
    })
}

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(25);
    let structure = &pdf.structure;

    // ── catalog_info ──
    let catalog = &structure.catalog;

    // ── pages_info ──
    let pages = &structure.pages;
    let page_count = pages.count.unwrap_or(0) as f64;
    let page_details = pages.page_details.as_deref().unwrap_or(&[]);

    let mut has_rotated: f64 = 0.0;
    let mut total_fonts: usize = 0;
    let mut total_xobjects: usize = 0;
    let mut font_counts_per_page: Vec<f64> = Vec::new();
    let mut xobject_counts_per_page: Vec<f64> = Vec::new();

    for page in page_details {
        if page.rotate.unwrap_or(0) != 0 {
            has_rotated = 1.0;
        }
        let fc = page.resources.fonts.as_deref().map_or(0, |f| f.len());
        total_fonts += fc;
        font_counts_per_page.push(fc as f64);

        let xc = page.resources.xobjects.as_deref().map_or(0, |x| x.len());
        total_xobjects += xc;
        xobject_counts_per_page.push(xc as f64);
    }

    // ── bookmarks_info ──
    let bookmarks = structure.bookmarks.as_deref().unwrap_or(&[]);
    let bookmark_count = bookmarks.len();
    let named_destinations = structure.named_destinations.as_deref().unwrap_or(&[]);
    let named_count = named_destinations.len();

    // ── Features in alphabetical order ──
    features.push("structure.bookmarks_info.bookmark_count", bookmark_count as f64);
    features.push("structure.bookmarks_info.has_bookmarks", if bookmark_count > 0 { 1.0 } else { 0.0 });
    features.push("structure.bookmarks_info.has_named_destinations", if named_count > 0 { 1.0 } else { 0.0 });
    features.push("structure.bookmarks_info.max_bookmark_depth",
        if bookmarks.is_empty() { 0.0 } else { max_bookmark_depth(bookmarks, 0) as f64 });
    features.push("structure.bookmarks_info.named_destinations_count", named_count as f64);
    features.push("structure.bookmarks_info.total_bookmark_count",
        count_bookmarks_total(bookmarks) as f64);
    features.push("structure.catalog_info.has_additional_actions",
        if catalog.additional_actions.as_deref().map(|v| !v.is_empty()).unwrap_or(false) { 1.0 } else { 0.0 });
    features.push("structure.catalog_info.has_catalog", 1.0);
    features.push("structure.catalog_info.has_dests_ref", 1.0);
    features.push("structure.catalog_info.has_metadata_ref", 1.0);
    features.push("structure.catalog_info.has_names_ref", 1.0);
    features.push("structure.catalog_info.has_open_action",
        if catalog.open_action.as_deref().map(|v| !v.is_empty()).unwrap_or(false) { 1.0 } else { 0.0 });
    features.push("structure.catalog_info.has_version",
        if catalog.version.as_deref().map(|v| !v.is_empty()).unwrap_or(false) { 1.0 } else { 0.0 });
    features.push("structure.pages_info.avg_font_resources_per_page",
        if font_counts_per_page.is_empty() { 0.0 } else { stats::avg_f64(&font_counts_per_page) });
    features.push("structure.pages_info.avg_xobject_resources_per_page",
        if xobject_counts_per_page.is_empty() { 0.0 } else { stats::avg_f64(&xobject_counts_per_page) });
    features.push("structure.pages_info.has_pages", 1.0);
    features.push("structure.pages_info.has_rotated_pages", has_rotated);
    features.push("structure.pages_info.kids_count",
        pages.kids.as_deref().map_or(0, |k| k.len()) as f64);
    features.push("structure.pages_info.page_count", page_count);
    features.push("structure.pages_info.page_details_count", page_details.len() as f64);
    features.push("structure.pages_info.total_font_resources", total_fonts as f64);
    features.push("structure.pages_info.total_xobject_resources", total_xobjects as f64);

    features
}
