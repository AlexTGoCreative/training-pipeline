//! PDF file type detection
//!
//! Identifies PDF files by scanning the first 1024 bytes for the `%PDF-` marker.

/// PDF detection result
///
/// Presence of this value (i.e. `Some(PDFDetectionResult)`) is the verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PDFDetectionResult;

/// Detect whether file data is a PDF.
///
/// Scans up to the first 1024 bytes for the `%PDF-` signature.
/// Returns `Some(PDFDetectionResult)` on match, `None` otherwise.
///
/// # Arguments
/// * `file_data` - Memory-mapped file contents
pub fn detect_pdf(file_data: &[u8]) -> Option<PDFDetectionResult> {
    let window = &file_data[..file_data.len().min(1024)];
    if window.windows(5).any(|w| w == b"%PDF-") {
        Some(PDFDetectionResult)
    } else {
        None
    }
}
