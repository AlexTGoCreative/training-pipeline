//! PDF document metadata from the Info dictionary (PDF spec §14.3.3)

use std::collections::HashMap;
use serde::Serialize;

/// PDF document metadata extracted from the Info dictionary
///
/// Standard fields defined in the PDF specification §14.3.3:
/// Title, Author, Subject, Keywords, Creator, Producer, CreationDate, ModDate
///
/// Dates are serialized as ISO 8601 strings: `"YYYY-MM-DDTHH:MM:SS±HH:MM"` or `"...Z"` for UTC
#[derive(Debug, Serialize, Default)]
pub struct MetadataInfo {
    /// The document's title
    pub title: Option<String>,

    /// The name of the person who created the document
    pub author: Option<String>,

    /// The subject of the document
    pub subject: Option<String>,

    /// Keywords associated with the document
    pub keywords: Option<String>,

    /// The name of the application that created the original document
    pub creator: Option<String>,

    /// The name of the application that converted/produced the PDF
    pub producer: Option<String>,

    /// Date and time the document was created (ISO 8601)
    pub creation_date: Option<String>,

    /// Date and time the document was most recently modified (ISO 8601)
    pub modification_date: Option<String>,

    /// Non-standard key-value pairs present in the Info dictionary
    ///
    /// Keys are the raw dictionary key names; values are lossy-decoded strings.
    /// `null` if no non-standard keys are present or extraction is not supported.
    pub custom_metadata: Option<HashMap<String, String>>,
}
