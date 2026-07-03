//! PDF objects feature extraction (category = "objects")
//!
//! Stream objects, object streams, JavaScript objects, form objects,
//! and embedded files.

use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::{encoding, math, stats};

const NUM_MURMURHASH_BINS: u32 = 16;

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(55);
    let objects = &pdf.objects;

    // ── embedded_files ──
    {
        let embedded_files = objects.embedded_files.as_deref().unwrap_or(&[]);
        let count = embedded_files.len() as f64;

        let mut sizes: Vec<f64> = Vec::new();
        let mut has_checksum_count: usize = 0;
        let mut mime_types: Vec<String> = Vec::new();

        for ef in embedded_files {
            sizes.push(ef.size.unwrap_or(0) as f64);
            if ef.checksum.as_deref().map(|c| !c.trim().is_empty()).unwrap_or(false) {
                has_checksum_count += 1;
            }
            if let Some(m) = ef.mime_type.as_deref().filter(|s| !s.trim().is_empty()) {
                mime_types.push(m.trim().to_lowercase());
            }
        }

        let total_size: f64 = sizes.iter().sum();
        let max_size = sizes.iter().cloned().fold(0.0_f64, f64::max);
        let unique_mimes: std::collections::HashSet<&str> = mime_types.iter().map(String::as_str).collect();

        // Alphabetical order
        features.push("objects.embedded_files.avg_size",
            if sizes.is_empty() { 0.0 } else { stats::avg_f64(&sizes) });
        features.push("objects.embedded_files.count", count);
        features.push("objects.embedded_files.has_checksum_count", has_checksum_count as f64);
        features.push("objects.embedded_files.has_embedded_files", if count > 0.0 { 1.0 } else { 0.0 });
        features.push("objects.embedded_files.max_size", max_size);
        features.push("objects.embedded_files.max_size_log",
            math::log_f64(max_size + 1.0, 10.0));
        if !mime_types.is_empty() {
            let bins: Vec<i64> = mime_types.iter()
                .map(|m| encoding::murmurhash_str(m, NUM_MURMURHASH_BINS) as i64)
                .collect();
            features.push("objects.embedded_files.mime_type_bins_avg", stats::avg_i64(&bins));
            features.push("objects.embedded_files.mime_type_bins_max", *bins.iter().max().unwrap() as f64);
            features.push("objects.embedded_files.mime_type_bins_mode",
                stats::mode(&bins).unwrap_or(0) as f64);
        } else {
            features.push("objects.embedded_files.mime_type_bins_avg", 0.0);
            features.push("objects.embedded_files.mime_type_bins_max", 0.0);
            features.push("objects.embedded_files.mime_type_bins_mode", 0.0);
        }
        features.push("objects.embedded_files.total_size", total_size);
        features.push("objects.embedded_files.total_size_log",
            math::log_f64(total_size + 1.0, 10.0));
        features.push("objects.embedded_files.unique_mime_type_count", unique_mimes.len() as f64);
    }

    // ── form_objects ──
    {
        let form_objects = objects.form_objects.as_deref().unwrap_or(&[]);
        let count = form_objects.len() as f64;
        let field_types_lower: Vec<String> = form_objects.iter()
            .filter_map(|fo| fo.field_type.as_deref().filter(|s| !s.is_empty()))
            .map(|s| s.to_lowercase())
            .collect();
        let field_type_set: std::collections::HashSet<&str> = field_types_lower.iter().map(String::as_str).collect();
        let forms_with_actions = form_objects.iter()
            .filter(|fo| fo.actions.as_deref().map(|a| !a.is_empty()).unwrap_or(false))
            .count();

        // Alphabetical order
        features.push("objects.form_objects.count", count);
        features.push("objects.form_objects.forms_with_actions_count", forms_with_actions as f64);
        features.push("objects.form_objects.has_button_fields",    if field_type_set.contains("btn") { 1.0 } else { 0.0 });
        features.push("objects.form_objects.has_choice_fields",    if field_type_set.contains("ch")  { 1.0 } else { 0.0 });
        features.push("objects.form_objects.has_form_actions", if forms_with_actions > 0 { 1.0 } else { 0.0 });
        features.push("objects.form_objects.has_forms", if count > 0.0 { 1.0 } else { 0.0 });
        features.push("objects.form_objects.has_signature_fields", if field_type_set.contains("sig") { 1.0 } else { 0.0 });
        features.push("objects.form_objects.has_text_fields",      if field_type_set.contains("tx")  { 1.0 } else { 0.0 });
        features.push("objects.form_objects.unique_field_type_count", field_type_set.len() as f64);
    }

    // ── javascript_objects ──
    {
        let javascript_objects = objects.javascript_objects.as_deref().unwrap_or(&[]);
        let count = javascript_objects.len() as f64;
        let code_lengths: Vec<f64> = javascript_objects.iter()
            .filter_map(|js| js.code.as_deref())
            .map(|c| c.chars().count() as f64)
            .collect();
        let total_code_length: f64 = code_lengths.iter().sum();
        let max_code_length = code_lengths.iter().cloned().fold(0.0_f64, f64::max);

        // Alphabetical order
        features.push("objects.javascript_objects.avg_code_length",
            if code_lengths.is_empty() { 0.0 } else { stats::avg_f64(&code_lengths) });
        features.push("objects.javascript_objects.count", count);
        features.push("objects.javascript_objects.has_javascript", if count > 0.0 { 1.0 } else { 0.0 });
        features.push("objects.javascript_objects.max_code_length", max_code_length);
        features.push("objects.javascript_objects.max_code_length_log",
            math::log_f64(max_code_length + 1.0, 10.0));
        features.push("objects.javascript_objects.total_code_length", total_code_length);
        features.push("objects.javascript_objects.total_code_length_log",
            math::log_f64(total_code_length + 1.0, 10.0));
    }

    // ── object_streams ──
    {
        let object_streams = objects.object_streams.as_deref().unwrap_or(&[]);
        let count = object_streams.len() as f64;

        let mut compressed_counts: Vec<f64> = Vec::new();
        let mut contained_counts: Vec<f64> = Vec::new();

        for os in object_streams {
            compressed_counts.push(os.compressed_objects_count.unwrap_or(0) as f64);
            contained_counts.push(os.contained_objects.as_deref().map_or(0, |c| c.len()) as f64);
        }

        let total_compressed: f64 = compressed_counts.iter().sum();
        let total_contained: f64 = contained_counts.iter().sum();

        // Alphabetical order
        features.push("objects.object_streams.avg_compressed_objects",
            if compressed_counts.is_empty() { 0.0 } else { stats::avg_f64(&compressed_counts) });
        features.push("objects.object_streams.avg_contained_objects",
            if contained_counts.is_empty() { 0.0 } else { stats::avg_f64(&contained_counts) });
        features.push("objects.object_streams.count", count);
        features.push("objects.object_streams.count_log",
            math::log_f64(count + 1.0, 10.0));
        features.push("objects.object_streams.max_compressed_objects",
            compressed_counts.iter().cloned().fold(0.0_f64, f64::max));
        features.push("objects.object_streams.total_compressed_objects", total_compressed);
        features.push("objects.object_streams.total_contained_objects", total_contained);
    }

    // ── stream_objects ──
    {
        let stream_objects = objects.stream_objects.as_deref().unwrap_or(&[]);
        let count = stream_objects.len() as f64;

        let mut types: Vec<String> = Vec::new();
        let mut subtypes: Vec<String> = Vec::new();
        let mut lengths: Vec<f64> = Vec::new();
        let mut filters: Vec<String> = Vec::new();

        for so in stream_objects {
            if let Some(t) = so.obj_type.as_deref().filter(|s| !s.trim().is_empty()) {
                types.push(t.trim().to_lowercase());
            }
            if let Some(st) = so.subtype.as_deref().filter(|s| !s.trim().is_empty()) {
                subtypes.push(st.trim().to_lowercase());
            }
            lengths.push(so.length.unwrap_or(0) as f64);
            if let Some(f) = so.filter.as_deref().filter(|s| !s.trim().is_empty()) {
                filters.push(f.trim().to_lowercase());
            }
        }

        let unique_types: std::collections::HashSet<&str> = types.iter().map(String::as_str).collect();
        let unique_subtypes: std::collections::HashSet<&str> = subtypes.iter().map(String::as_str).collect();
        let total_length: f64 = lengths.iter().sum();
        let max_length = lengths.iter().cloned().fold(0.0_f64, f64::max);
        let unique_filters: std::collections::HashSet<&str> = filters.iter().map(String::as_str).collect();

        // Alphabetical order
        features.push("objects.stream_objects.avg_length",
            if lengths.is_empty() { 0.0 } else { stats::avg_f64(&lengths) });
        features.push("objects.stream_objects.count", count);
        features.push("objects.stream_objects.count_log",
            math::log_f64(count + 1.0, 10.0));
        features.push("objects.stream_objects.has_flatedecode",
            if unique_filters.contains("flatedecode") { 1.0 } else { 0.0 });
        features.push("objects.stream_objects.max_length", max_length);
        features.push("objects.stream_objects.max_length_log",
            math::log_f64(max_length + 1.0, 10.0));
        features.push("objects.stream_objects.total_length", total_length);
        features.push("objects.stream_objects.total_length_log",
            math::log_f64(total_length + 1.0, 10.0));
        if !types.is_empty() {
            let bins: Vec<i64> = types.iter()
                .map(|t| encoding::murmurhash_str(t, NUM_MURMURHASH_BINS) as i64)
                .collect();
            features.push("objects.stream_objects.type_bins_avg", stats::avg_i64(&bins));
            features.push("objects.stream_objects.type_bins_max", *bins.iter().max().unwrap() as f64);
            features.push("objects.stream_objects.type_bins_mode",
                stats::mode(&bins).unwrap_or(0) as f64);
        } else {
            features.push("objects.stream_objects.type_bins_avg", 0.0);
            features.push("objects.stream_objects.type_bins_max", 0.0);
            features.push("objects.stream_objects.type_bins_mode", 0.0);
        }
        features.push("objects.stream_objects.unique_filter_count", unique_filters.len() as f64);
        features.push("objects.stream_objects.unique_subtype_count", unique_subtypes.len() as f64);
        features.push("objects.stream_objects.unique_type_count", unique_types.len() as f64);
    }

    features
}
