//! Trailer-level PDF feature extraction (category = "trailer")
//!
//! If the PDF has no trailer, an empty FeatureVector is returned (mirrors the
//! Python aggregator behaviour when the preprocessor returns None).

use crate::extractor::FeatureVector;
use argus_parser::PDFData;

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(8);

    let trailer = match &pdf.trailer {
        Some(t) => t,
        None => {
            // Trailer absent: emit zero defaults so feature name sets always
            // match Python (which always produces these 8 features).
            for key in &[
                "trailer.extract_trailer_info.has_encrypt_ref",
                "trailer.extract_trailer_info.has_id",
                "trailer.extract_trailer_info.has_prev",
                "trailer.extract_trailer_info.has_root_ref",
                "trailer.extract_trailer_info.id_count",
                "trailer.extract_trailer_info.prev_log",
                "trailer.extract_trailer_info.size",
                "trailer.extract_trailer_info.size_log",
            ] {
                features.push(key, 0.0);
            }
            return features;
        }
    };

    let size = trailer.size.unwrap_or(0) as f64;
    let prev_val = trailer.prev.unwrap_or(0);
    let has_prev = if prev_val != 0 { 1.0_f64 } else { 0.0 };
    let id_count = trailer.id.as_ref().map_or(0, |v| v.len());

    features.push("trailer.extract_trailer_info.has_encrypt_ref", if trailer.encrypt_ref.is_some() { 1.0 } else { 0.0 });
    features.push("trailer.extract_trailer_info.has_id",    if id_count > 0 { 1.0 } else { 0.0 });
    features.push("trailer.extract_trailer_info.has_prev", has_prev);
    features.push("trailer.extract_trailer_info.has_root_ref",    if trailer.root_ref.is_some()    { 1.0 } else { 0.0 });
    features.push("trailer.extract_trailer_info.id_count", id_count as f64);
    features.push(
        "trailer.extract_trailer_info.prev_log",
        if has_prev > 0.0 { (prev_val as f64 + 1.0).log10() } else { 0.0 },
    );
    features.push("trailer.extract_trailer_info.size",     size);
    features.push("trailer.extract_trailer_info.size_log", (size + 1.0).log10());

    features
}
