//! PDF inspection result top-level structure

use serde::Serialize;
use super::objects::ObjectsInfo;
use super::document::DocumentInfo;
use super::xref::XrefInfo;
use super::structure::StructureInfo;
use super::actions::ActionInfo;
use super::fonts::FontInfo;
use super::trailer::TrailerInfo;
use super::images::ImageInfo;
use super::metadata::MetadataInfo;
use super::annotation::AnnotationInfo;

/// PDF data structure containing all PDF information
#[derive(Debug, Serialize, Default)]
pub struct PDFData {
    /// Document metadata from the Info dictionary
    pub metadata: MetadataInfo,
    /// Top-level document information (version, encryption, page/object counts)
    pub document: DocumentInfo,
    /// Cross-reference table information
    pub xref: XrefInfo,
    /// Document structure (catalog, pages, bookmarks, destinations)
    pub structure: StructureInfo,
    /// Classified object information (streams, object streams, JS, forms, embedded files)
    pub objects: ObjectsInfo,
    /// Annotations extracted from the PDF; `null` when none are found.
    pub annotations: Option<Vec<AnnotationInfo>>,
    /// Trailer dictionary information, or `null` when the PDF could not be parsed.
    pub trailer: Option<TrailerInfo>,
    /// Font resources found across all pages, or `null` when none are present.
    pub fonts: Option<Vec<FontInfo>>,
    /// Image XObjects extracted from the PDF, or `null` when none are present.
    pub images: Option<Vec<ImageInfo>>,
    /// Actions found in outline items and page annotations, or `null` when none are present.
    pub actions: Option<Vec<ActionInfo>>,
}

/// Wrapper for PDF inspection result
#[derive(Debug, Serialize, Default)]
pub struct FileInfoPDF {
    /// All PDF data nested under the 'pdf' field
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pdf: Option<PDFData>,

}

