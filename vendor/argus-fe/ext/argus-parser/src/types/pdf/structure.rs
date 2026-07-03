//! PDF document structure types

use serde::Serialize;

/// Top-level PDF structure information
#[derive(Debug, Serialize, Default)]
pub struct StructureInfo {
    /// Catalog dictionary information
    pub catalog: CatalogInfo,
    /// Pages tree information
    pub pages: PagesInfo,
    /// Document bookmarks (outline items)
    pub bookmarks: Option<Vec<BookmarkInfo>>,
    /// Named destinations
    pub named_destinations: Option<Vec<String>>,
}

/// PDF Catalog dictionary information
#[derive(Debug, Serialize, Default)]
pub struct CatalogInfo {
    /// PDF version override from catalog (not header)
    pub version: Option<String>,
    /// Open action destination or action
    pub open_action: Option<String>,
    /// Additional actions (AA dictionary)
    pub additional_actions: Option<String>,
}

/// PDF Pages tree information
#[derive(Debug, Serialize, Default)]
pub struct PagesInfo {
    /// Total page count from the root Pages node
    pub count: Option<u32>,
    /// Object IDs of the direct children of the root Pages node
    pub kids: Option<Vec<u32>>,
    /// Per-page details (capped at MAX_PAGES_DETAIL)
    pub page_details: Option<Vec<PageDetail>>,
}

/// Per-page structure information
#[derive(Debug, Serialize)]
pub struct PageDetail {
    /// Media box bounding rectangle [left, bottom, right, top]
    pub media_box: Option<[f32; 4]>,
    /// Crop box bounding rectangle [left, bottom, right, top]
    pub crop_box: Option<[f32; 4]>,
    /// Page rotation in degrees (0, 90, 180, 270)
    pub rotate: Option<i32>,
    /// Resources referenced by this page
    pub resources: PageResources,
}

/// Resource names referenced by a page
#[derive(Debug, Serialize, Default)]
pub struct PageResources {
    /// Font resource names (e.g. ["F1", "F2"])
    pub fonts: Option<Vec<String>>,
    /// XObject resource names
    pub xobjects: Option<Vec<String>>,
    /// Extended graphics state resource names
    pub ext_gstate: Option<Vec<String>>,
    /// Pattern resource names
    pub patterns: Option<Vec<String>>,
}

/// A bookmark (outline item) in the document
#[derive(Debug, Serialize)]
pub struct BookmarkInfo {
    /// Child bookmarks
    pub children: Option<Vec<BookmarkInfo>>,
}
