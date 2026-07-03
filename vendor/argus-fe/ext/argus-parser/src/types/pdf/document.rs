//! PDF document top-level information

use serde::Serialize;

/// Top-level PDF document information extracted from the file header and trailer.
#[derive(Debug, Serialize, Default)]
pub struct DocumentInfo {
    /// PDF version string extracted from the file header (e.g., "1.7", "2.0")
    pub version: Option<String>,
    /// Whether the document is encrypted (presence of /Encrypt in trailer)
    pub is_encrypted: Option<bool>,
    /// Total number of pages in the document (from the Pages tree /Count)
    pub page_count: Option<u32>,
    /// Total number of objects declared in the trailer (/Size field)
    pub object_count: Option<u32>,
    /// Highest possible object ID (object_count - 1)
    pub max_object_id: Option<u32>,
}
