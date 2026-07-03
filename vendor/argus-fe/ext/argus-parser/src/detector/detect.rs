//! File type detection module
//!
//! Provides fast file type identification before full parsing.
//! Used by the AV engine to route files to appropriate parsers.

use std::path::Path;
use super::pe;
use super::pdf;

use crate::parse::mmap_cache;
use crate::utils::budgeted_reader::MemoryMappedFile;

/// Detected file type with optional subtype information
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectedFileType {
    /// PE (Portable Executable) with subtype (exe / dll / .NET / EFI / …)
    PE(pe::PEDetectionResult),
    /// PDF document
    PDF(pdf::PDFDetectionResult),
    /// Unknown or unsupported file type (empty buffers, plain text, …)
    Unknown,
}

/// Detect file type by analyzing file structure
///
/// Performs fast classification by checking file signatures
/// and structure. Returns `Unknown` for files that can't be classified.
///
/// The detector performs structural validation but allows edge cases through.
/// The parser will perform deep validation and report detailed errors.
///
/// # Arguments
/// * `file_path` - Path to the file to analyze
///
/// # Returns
/// * `Ok(DetectedFileType)` - Successfully identified file type or Unknown
/// * `Err(String)` - Detection failed due to I/O error
pub fn detect<P: AsRef<Path>>(file_path: P) -> Result<DetectedFileType, String> {
    let path = file_path.as_ref();

    // Memory-map file once for all detectors
    let mmap = MemoryMappedFile::new(path)
        .map_err(|e| format!("Failed to open file: {}", e))?;

    let file_data = mmap.data();

    // PE (Windows Portable Executable) — MZ magic is unambiguous.
    if let Some(result) = pe::detect_pe(file_data) {
        mmap_cache::cache_mmap(path.to_path_buf(), mmap);
        return Ok(DetectedFileType::PE(result));
    }

    // PDF documents — `%PDF-` marker anywhere in the first 1024 bytes.
    if let Some(result) = pdf::detect_pdf(file_data) {
        mmap_cache::cache_mmap(path.to_path_buf(), mmap);
        return Ok(DetectedFileType::PDF(result));
    }

    Ok(DetectedFileType::Unknown)
}
