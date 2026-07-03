//! Action feature extraction (category = "actions")

use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::{encoding, math, sequence, stats};

const NUM_MURMURHASH_BINS: u32 = 16;

const SUSPICIOUS_SUBTYPES: &[&str] = &["javascript", "launch", "uri", "submitform", "importdata", "gotor"];

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(26);
    let actions = pdf.actions.as_deref().unwrap_or(&[]);

    let total_count = actions.len() as f64;
    let total_count_log = math::log_f64(total_count + 1.0, 10.0);

    // Collect subtypes (lowercase)
    let subtypes: Vec<String> = actions.iter()
        .map(|a| a.action_subtype.as_deref().unwrap_or("").trim().to_lowercase())
        .collect();
    let subtype_set: std::collections::HashSet<&str> = subtypes.iter().map(String::as_str).collect();

    let has_goto = if subtype_set.contains("goto") { 1.0 } else { 0.0 };
    let has_gotor = if subtype_set.contains("gotor") { 1.0 } else { 0.0 };
    let has_javascript = if subtype_set.contains("javascript") { 1.0 } else { 0.0 };
    let has_launch = if subtype_set.contains("launch") { 1.0 } else { 0.0 };
    let has_named = if subtype_set.contains("named") { 1.0 } else { 0.0 };
    let has_submitform = if subtype_set.contains("submitform") { 1.0 } else { 0.0 };
    let has_uri = if subtype_set.contains("uri") { 1.0 } else { 0.0 };

    let javascript_count = subtypes.iter().filter(|s| s.as_str() == "javascript").count() as f64;
    let launch_count = subtypes.iter().filter(|s| s.as_str() == "launch").count() as f64;
    let uri_count = subtypes.iter().filter(|s| s.as_str() == "uri").count() as f64;

    let non_empty_subtypes: Vec<&str> = subtypes.iter().filter(|s| !s.is_empty()).map(String::as_str).collect();
    let unique_subtype_count =
        non_empty_subtypes.iter().collect::<std::collections::HashSet<_>>().len() as f64;
    let suspicious_subtype_count =
        subtypes.iter().filter(|s| SUSPICIOUS_SUBTYPES.contains(&s.as_str())).count() as f64;

    // JavaScript analysis
    let js_lengths: Vec<usize> = actions.iter().filter_map(|a| {
        a.javascript
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(sequence::len_str)
    }).collect();
    let javascript_total_length: usize = js_lengths.iter().sum();
    let has_javascript_code = if js_lengths.is_empty() { 0.0 } else { 1.0 };
    let javascript_max_length = js_lengths.iter().copied().max().unwrap_or(0) as f64;
    let javascript_total_length_f64 = javascript_total_length as f64;
    let javascript_total_length_log = math::log_f64(javascript_total_length_f64 + 1.0, 10.0);

    // URI analysis
    let uris: Vec<&str> = actions.iter()
        .filter_map(|a| a.uri.as_deref().filter(|s| !s.trim().is_empty()))
        .collect();
    let has_uri_content = if uris.is_empty() { 0.0 } else { 1.0 };
    let unique_uris: std::collections::HashSet<&str> = uris.iter().copied().collect();
    let uri_unique_count = unique_uris.len() as f64;

    // File spec analysis
    let file_spec_count = actions.iter()
        .filter(|a| a.file_spec.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false))
        .count() as f64;
    let has_file_spec = if file_spec_count > 0.0 { 1.0 } else { 0.0 };

    // Murmurhash bins for non-empty subtypes
    let (subtype_bins_avg, subtype_bins_max, subtype_bins_mode) = if !non_empty_subtypes.is_empty() {
        let bins: Vec<i64> = non_empty_subtypes.iter()
            .map(|s| encoding::murmurhash_str(s, NUM_MURMURHASH_BINS) as i64)
            .collect();
        (
            stats::avg_i64(&bins),
            *bins.iter().max().unwrap() as f64,
            stats::mode(&bins).unwrap_or(0) as f64,
        )
    } else {
        (0.0, 0.0, 0.0)
    };

    // Emit in strict alphabetical order by feature name.
    features.push("actions.extract_action_info.file_spec_count", file_spec_count);
    features.push("actions.extract_action_info.has_file_spec", has_file_spec);
    features.push("actions.extract_action_info.has_goto", has_goto);
    features.push("actions.extract_action_info.has_gotor", has_gotor);
    features.push("actions.extract_action_info.has_javascript", has_javascript);
    features.push("actions.extract_action_info.has_javascript_code", has_javascript_code);
    features.push("actions.extract_action_info.has_launch", has_launch);
    features.push("actions.extract_action_info.has_named", has_named);
    features.push("actions.extract_action_info.has_submitform", has_submitform);
    features.push("actions.extract_action_info.has_uri", has_uri);
    features.push("actions.extract_action_info.has_uri_content", has_uri_content);
    features.push("actions.extract_action_info.javascript_count", javascript_count);
    features.push("actions.extract_action_info.javascript_max_length", javascript_max_length);
    features.push("actions.extract_action_info.javascript_total_length", javascript_total_length_f64);
    features.push("actions.extract_action_info.javascript_total_length_log", javascript_total_length_log);
    features.push("actions.extract_action_info.launch_count", launch_count);
    features.push("actions.extract_action_info.subtype_bins_avg", subtype_bins_avg);
    features.push("actions.extract_action_info.subtype_bins_max", subtype_bins_max);
    features.push("actions.extract_action_info.subtype_bins_mode", subtype_bins_mode);
    features.push("actions.extract_action_info.suspicious_subtype_count", suspicious_subtype_count);
    features.push("actions.extract_action_info.total_count", total_count);
    features.push("actions.extract_action_info.total_count_log", total_count_log);
    features.push("actions.extract_action_info.unique_subtype_count", unique_subtype_count);
    features.push("actions.extract_action_info.uri_count", uri_count);
    features.push("actions.extract_action_info.uri_unique_count", uri_unique_count);

    features
}
