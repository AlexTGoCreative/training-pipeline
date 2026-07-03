//! Annotation feature extraction (category = "annotations")

use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::{encoding, math, stats};

const NUM_MURMURHASH_BINS: u32 = 16;

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(18);
    let annotations = pdf.annotations.as_deref().unwrap_or(&[]);

    let total_count = annotations.len() as f64;

    let subtypes_lower: Vec<String> = annotations.iter()
        .filter_map(|a| a.subtype)
        .map(|s| s.trim().to_lowercase())
        .collect();

    let unique_subtypes: std::collections::HashSet<&str> =
        subtypes_lower.iter().map(String::as_str).collect();

    let action_count = annotations.iter()
        .filter(|a| a.action.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false))
        .count();

    let destination_count = annotations.iter()
        .filter(|a| a.destination.as_deref().map(|d| !d.is_empty()).unwrap_or(false))
        .count();

    let contents_count = annotations.iter()
        .filter(|a| a.contents.as_deref().map(|c| !c.is_empty()).unwrap_or(false))
        .count();

    let unique_pages: std::collections::HashSet<u32> = annotations.iter()
        .filter_map(|a| a.page_number)
        .collect();

    let true_hyperlink_count = annotations.iter().filter(|a| {
        a.subtype.map(|s| s.eq_ignore_ascii_case("link")).unwrap_or(false)
            && (a.action.is_some() || a.destination.as_deref().map(|d| !d.is_empty()).unwrap_or(false))
    }).count();

    // Emit in strict alphabetical order by feature name
    features.push("annotations.extract_annotation_info.action_count", action_count as f64);
    features.push("annotations.extract_annotation_info.contents_count", contents_count as f64);
    features.push("annotations.extract_annotation_info.destination_count", destination_count as f64);
    features.push("annotations.extract_annotation_info.has_action", if action_count > 0 { 1.0 } else { 0.0 });
    features.push("annotations.extract_annotation_info.has_contents", if contents_count > 0 { 1.0 } else { 0.0 });
    features.push("annotations.extract_annotation_info.has_destination", if destination_count > 0 { 1.0 } else { 0.0 });
    features.push("annotations.extract_annotation_info.has_fileattachment", if unique_subtypes.contains("fileattachment") { 1.0 } else { 0.0 });
    features.push("annotations.extract_annotation_info.has_link", if unique_subtypes.contains("link") { 1.0 } else { 0.0 });
    features.push("annotations.extract_annotation_info.has_screen", if unique_subtypes.contains("screen") { 1.0 } else { 0.0 });
    features.push("annotations.extract_annotation_info.has_widget", if unique_subtypes.contains("widget") { 1.0 } else { 0.0 });

    if !subtypes_lower.is_empty() {
        let bins: Vec<i64> = subtypes_lower.iter()
            .map(|s| encoding::murmurhash_str(s, NUM_MURMURHASH_BINS) as i64)
            .collect();
        features.push("annotations.extract_annotation_info.subtype_bins_avg", stats::avg_i64(&bins));
        features.push("annotations.extract_annotation_info.subtype_bins_max",
            *bins.iter().max().unwrap() as f64);
        features.push("annotations.extract_annotation_info.subtype_bins_mode",
            stats::mode(&bins).unwrap_or(0) as f64);
    } else {
        features.push("annotations.extract_annotation_info.subtype_bins_avg", 0.0);
        features.push("annotations.extract_annotation_info.subtype_bins_max", 0.0);
        features.push("annotations.extract_annotation_info.subtype_bins_mode", 0.0);
    }

    features.push("annotations.extract_annotation_info.total_count", total_count);
    features.push("annotations.extract_annotation_info.total_count_log",
        math::log_f64(total_count + 1.0, 10.0));
    features.push("annotations.extract_annotation_info.true_hyperlink_count", true_hyperlink_count as f64);
    features.push("annotations.extract_annotation_info.unique_page_count", unique_pages.len() as f64);
    features.push("annotations.extract_annotation_info.unique_subtype_count", unique_subtypes.len() as f64);

    features
}
