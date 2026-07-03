//! Embedded objects container — format-agnostic content extracted from documents.
//!
//! Currently populated by the PDF parser only.

use serde::Serialize;

/// A single hyperlink extracted from a document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hyperlink {
    /// The full URL string.
    pub url: String,
}

/// Embedded content objects found inside a parsed document.
///
/// Each field is independently optional so that different format parsers can
/// populate only the fields they support.
#[derive(Debug, Clone, Serialize, Default)]
pub struct EmbeddedObjects {
    /// Hyperlinks extracted from document content, capped at the configured limit.
    /// `null` when none are extracted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hyperlinks: Option<Vec<Hyperlink>>,
}
