//! Font feature extraction (category = "fonts")

use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::{encoding, stats};

const NUM_MURMURHASH_BINS: u32 = 16;

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(24);
    let fonts = pdf.fonts.as_deref().unwrap_or(&[]);

    // ── font_name_info ──
    {
        let base_font_names: Vec<String> = fonts.iter()
            .filter_map(|f| f.base_font.as_deref())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let unique_base_fonts: std::collections::HashSet<&str> =
            base_font_names.iter().map(String::as_str).collect();

        let encoding_values_lower: std::collections::HashSet<String> = fonts.iter()
            .filter_map(|f| f.encoding.as_deref())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_lowercase())
            .collect();

        if !base_font_names.is_empty() {
            let bins: Vec<i64> = base_font_names.iter()
                .map(|s| encoding::murmurhash_str(s, NUM_MURMURHASH_BINS) as i64)
                .collect();
            features.push("fonts.font_name_info.base_font_bins_avg", stats::avg_i64(&bins));
            features.push("fonts.font_name_info.base_font_bins_max", *bins.iter().max().unwrap() as f64);
            features.push("fonts.font_name_info.base_font_bins_mode",
                stats::mode(&bins).unwrap_or(0) as f64);
        } else {
            features.push("fonts.font_name_info.base_font_bins_avg", 0.0);
            features.push("fonts.font_name_info.base_font_bins_max", 0.0);
            features.push("fonts.font_name_info.base_font_bins_mode", 0.0);
        }
        features.push("fonts.font_name_info.has_identity_h",
            if encoding_values_lower.contains("identity-h") { 1.0 } else { 0.0 });
        features.push("fonts.font_name_info.has_identity_v",
            if encoding_values_lower.contains("identity-v") { 1.0 } else { 0.0 });
        features.push("fonts.font_name_info.has_macexpertencoding",
            if encoding_values_lower.contains("macexpertencoding") { 1.0 } else { 0.0 });
        features.push("fonts.font_name_info.has_macromanencoding",
            if encoding_values_lower.contains("macromanencoding") { 1.0 } else { 0.0 });
        features.push("fonts.font_name_info.has_winansiencoding",
            if encoding_values_lower.contains("winansiencoding") { 1.0 } else { 0.0 });
        features.push("fonts.font_name_info.unique_base_font_count", unique_base_fonts.len() as f64);
    }

    // ── font_table_info ──
    {
        let total_count = fonts.len();
        let embedded_count = fonts.iter().filter(|f| f.embedded.unwrap_or(false)).count();
        let has_descriptor_count = fonts.len();

        let subtypes_lower: Vec<String> = fonts.iter()
            .filter_map(|f| f.subtype)
            .map(|s| s.trim().to_lowercase())
            .collect();

        let unique_subtypes: std::collections::HashSet<&str> = subtypes_lower.iter()
            .map(String::as_str)
            .collect();

        let encodings_lower: Vec<String> = fonts.iter()
            .filter_map(|f| f.encoding.as_deref().filter(|s| !s.is_empty()))
            .map(|s| s.trim().to_lowercase())
            .collect();
        let unique_encodings: std::collections::HashSet<&str> = encodings_lower.iter().map(String::as_str).collect();

        features.push("fonts.font_table_info.embedded_count", embedded_count as f64);
        features.push("fonts.font_table_info.embedded_ratio",
            if total_count > 0 { embedded_count as f64 / total_count as f64 } else { 0.0 });
        features.push("fonts.font_table_info.has_cid_font",
            if unique_subtypes.iter().any(|s| s.starts_with("cidfont")) { 1.0 } else { 0.0 });
        features.push("fonts.font_table_info.has_descriptor_count", has_descriptor_count as f64);
        features.push("fonts.font_table_info.has_descriptor_ratio",
            if total_count > 0 { has_descriptor_count as f64 / total_count as f64 } else { 0.0 });
        features.push("fonts.font_table_info.has_truetype",  if unique_subtypes.contains("truetype")  { 1.0 } else { 0.0 });
        features.push("fonts.font_table_info.has_type1",     if unique_subtypes.contains("type1")     { 1.0 } else { 0.0 });
        features.push("fonts.font_table_info.has_type3",     if unique_subtypes.contains("type3")     { 1.0 } else { 0.0 });
        features.push("fonts.font_table_info.not_embedded_count", (total_count - embedded_count) as f64);
        if !subtypes_lower.is_empty() {
            let bins: Vec<i64> = subtypes_lower.iter()
                .map(|s| encoding::murmurhash_str(s, NUM_MURMURHASH_BINS) as i64)
                .collect();
            features.push("fonts.font_table_info.subtype_bins_avg", stats::avg_i64(&bins));
            features.push("fonts.font_table_info.subtype_bins_max", *bins.iter().max().unwrap() as f64);
            features.push("fonts.font_table_info.subtype_bins_mode",
                stats::mode(&bins).unwrap_or(0) as f64);
        } else {
            features.push("fonts.font_table_info.subtype_bins_avg", 0.0);
            features.push("fonts.font_table_info.subtype_bins_max", 0.0);
            features.push("fonts.font_table_info.subtype_bins_mode", 0.0);
        }
        features.push("fonts.font_table_info.total_count", total_count as f64);
        features.push("fonts.font_table_info.unique_encoding_count", unique_encodings.len() as f64);
        features.push("fonts.font_table_info.unique_subtype_count", unique_subtypes.len() as f64);
    }

    features
}
