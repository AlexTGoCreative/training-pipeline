//! Thread Local Storage (TLS) feature extraction for PE files
//!
//! 1:1 match with Python TlsAggregator.
//! Category: "tls", one function: "tls_info" → extract_tls_info(tls)
//! Features are pushed in alphabetical order (Python FeatureAggregator sorts).

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::toolkit::math;

/// Extract TLS features from PE data
/// Matches Python extract_tls_info exactly (10 features, alphabetical order).
pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(10);
    let tls = &pe_data.tls;

    // --- extract_tls_info ---

    let num_callbacks = tls.callbacks.len();

    let zero_fill = tls.sizeof_zero_fill.unwrap_or(0) as i64;

    let chars = tls.characteristics.unwrap_or(0) as i64;

    let has_template = if tls.data_template.as_ref().map_or(false, |t| !t.is_empty()) { 1 } else { 0 };
    let template_bytes = tls.data_template.as_ref().map_or(0i64, |t| (t.len() as i64) / 2);

    let raw_data_size = tls.addressof_raw_data.map_or(0i64, |(start, end)| {
        if end > start { (end - start) as i64 } else { 0 }
    });

    // Features in alphabetical order
    features.push("tls.tls_info.characteristics_nonzero", if chars != 0 { 1.0 } else { 0.0 });
    features.push("tls.tls_info.data_template_size", template_bytes as f64);
    features.push("tls.tls_info.data_template_size_log", math::log_f64((template_bytes + 1) as f64, 10.0));
    features.push("tls.tls_info.has_callbacks", if num_callbacks > 0 { 1.0 } else { 0.0 });
    features.push("tls.tls_info.has_data_template", has_template as f64);
    features.push("tls.tls_info.num_callbacks", num_callbacks as f64);
    features.push("tls.tls_info.raw_data_range_size", raw_data_size as f64);
    features.push("tls.tls_info.raw_data_range_size_log", math::log_f64((raw_data_size + 1) as f64, 10.0));
    features.push("tls.tls_info.sizeof_zero_fill", zero_fill as f64);
    features.push("tls.tls_info.sizeof_zero_fill_log", math::log_f64((zero_fill + 1) as f64, 10.0));

    features
}
