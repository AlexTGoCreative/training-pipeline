//! PDF document-level information extractor
//!
//! Extracts top-level document metadata from:
//! - The raw file header bytes (version — O(1), no PDF object allocation)
//! - The shared `File<&[u8]>` parsed once in `pdf_collector` (trailer + page tree root)
//!
//! Receiving an already-parsed `File` means this extractor never re-parses the
//! xref table.  The page count is O(1) via the /Count field on the root Pages node.

use crate::types::pdf::document::DocumentInfo;
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};
use super::shared::PdfFile;

/// Extract top-level document information.
///
/// `file` is the PDF already parsed by `pdf_collector` — this function never
/// re-parses the xref table.  If `file` is `None` (parse failed upstream) the
/// version is still extracted from the raw header and all other fields are `None`.
///
/// Panics inside the implementation are caught and recorded in `error_collector`.
pub fn extract_document_info<'f>(
    pdf_data: &[u8],
    file: Option<&'f PdfFile<'f>>,
    error_collector: &mut ErrorCollector,
) -> DocumentInfo {
    collect_component_part(BinaryComponent::PDFDocument, error_collector, || {
        // `file?` short-circuits to None when the file failed to parse upstream;
        // collect_component_part then returns None and the fallback below applies.
        Some(extract_document_info_impl(pdf_data, file?))
    })
    .unwrap_or_else(|| DocumentInfo {
        version: parse_pdf_version(pdf_data),
        ..Default::default()
    })
}

/// Parse the PDF version string from the raw file header.
///
/// Reads at most 20 bytes — O(1), allocates only the final `String`.
/// Returns `None` if the header does not start with `%PDF-`.
#[inline]
fn parse_pdf_version(data: &[u8]) -> Option<String> {
    const PREFIX: &[u8] = b"%PDF-";
    let header = &data[..data.len().min(20)];
    if !header.starts_with(PREFIX) {
        return None;
    }
    let rest = &header[PREFIX.len()..];
    // Version ends at any whitespace, NUL, or after at most 5 chars ("2.0\r\n" etc.)
    let end = rest
        .iter()
        .position(|&b| matches!(b, b'\n' | b'\r' | b' ' | 0))
        .unwrap_or_else(|| rest.len().min(5));
    std::str::from_utf8(&rest[..end]).ok().map(str::to_owned)
}

/// Core implementation — panics are caught by the caller.
fn extract_document_info_impl(pdf_data: &[u8], file: &PdfFile<'_>) -> DocumentInfo {
    // Version comes from raw header bytes — O(1), no PDF object allocation.
    let version = parse_pdf_version(pdf_data);

    let is_encrypted = Some(file.trailer.encrypt_dict.is_some());

    // Trailer /Size = highest object number + 1 (always positive for valid PDFs).
    let total_size = file.trailer.size;
    let object_count = (total_size > 0).then(|| total_size as u32);
    let max_object_id = object_count.map(|count| count - 1);

    // num_pages() follows Catalog → Pages → /Count.  Typically O(1).
    let page_count = Some(file.num_pages());

    DocumentInfo {
        version,
        is_encrypted,
        page_count,
        object_count,
        max_object_id,
    }
}
