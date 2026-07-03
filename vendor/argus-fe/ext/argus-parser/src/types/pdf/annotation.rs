//! PDF annotation resource type.

use serde::Serialize;

/// Metadata for a single annotation found in the PDF.
///
/// Fields map to the PDF annotation dictionary entries (ISO 32000 §12.5).
/// All fields are `Option` — a value is `None` when the PDF omits that entry
/// or when the value is the implicit default.
#[derive(Debug, Serialize, Default)]
pub struct AnnotationInfo {
    /// 1-indexed page number on which this annotation appears.
    pub page_number: Option<u32>,

    /// Annotation subtype name (e.g. "Link", "Widget", "Text", "Highlight").
    /// Mapped to `&'static str` for well-known types; `None` for unrecognised subtypes.
    pub subtype: Option<&'static str>,

    /// Bounding rectangle `[left, bottom, right, top]` in default user space units.
    pub rect: Option<[f32; 4]>,

    /// Text content associated with the annotation (the /Contents entry).
    /// For text annotations this is the note text; for links it is typically absent.
    pub contents: Option<String>,

    /// Annotation flags bit-field (PDF /F entry).
    /// `None` when zero (the spec default — implies no special flags are set).
    pub flags: Option<u32>,

    /// Action type name extracted from the /A dictionary's /S (Subtype) key.
    /// Examples: "URI", "GoTo", "GoToR", "Launch", "Named", "JavaScript".
    /// `None` when no /A entry is present.
    pub action: Option<&'static str>,

    /// Named destination string from the /Dest entry, when the destination is
    /// a named reference (e.g. a bookmark name).  `None` when /Dest is absent,
    /// is an explicit page-destination array, or cannot be decoded as UTF-8.
    pub destination: Option<String>,
}
