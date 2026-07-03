//! Overlay data feature extraction for PE files
//!
//! Replicates the Python implementation exactly.
//! Extracts features from PE overlay data.
//! Overlay is data appended after the end of the PE structure.
//! Can contain:
//! - Installer data (NSIS, Inno Setup, etc.)
//! - Embedded archives
//! - Additional payloads (malware often hides here)
//! - Digital signatures (older method)

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::toolkit::math;

/// Extract overlay features from PE data
/// Corresponds to Python's extract_overlay_info
pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(6);
    let overlay = &pe_data.overlay;

    let size = overlay.size.unwrap_or(0);
    let offset = overlay.offset.unwrap_or(0);

    // Output features in alphabetical order to match Python CSV

    // 1. has_overlay
    features.push("overlay.overlay_info.has_overlay", if size > 0 { 1.0 } else { 0.0 });

    // 2. offset (raw)
    features.push("overlay.overlay_info.offset", offset as f64);

    // 3. offset_log — Python: math.log(offset) with default base=10
    let offset_log = math::log_i64((offset + 1) as i64, 10.0);
    features.push("overlay.overlay_info.offset_log", offset_log);

    // 4. overlay_to_file_ratio — size / (offset + size), total_file = offset + size
    let total_file = offset + size;
    let overlay_to_file_ratio = if total_file > 0 {
        size as f64 / total_file as f64
    } else {
        0.0
    };
    features.push("overlay.overlay_info.overlay_to_file_ratio", overlay_to_file_ratio);

    // 5. size (raw)
    features.push("overlay.overlay_info.size", size as f64);

    // 6. size_log — Python: math.log(size) with default base=10
    let size_log = math::log_i64((size + 1) as i64, 10.0);
    features.push("overlay.overlay_info.size_log", size_log);

    features
}
