//! Object relational analysis (category = "object_relations")
//!
//! Compression density in object streams, (type, subtype) combination
//! diversity, stream filter complexity, and generation-number distribution.

use std::collections::HashMap;
use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::{encoding, stats};

const NUM_MURMURHASH_BINS: u32 = 16;

const STANDARD_FILTERS: &[&str] = &[
    "flatedecode", "dctdecode", "jpxdecode", "ccittfaxdecode",
    "jbig2decode", "lzwdecode", "asciihexdecode", "ascii85decode",
    "runlengthdecode", "crypt",
];

fn std_dev(values: &[f64]) -> f64 {
    if values.len() < 2 { return 0.0; }
    let avg = values.iter().sum::<f64>() / values.len() as f64;
    (values.iter().map(|v| (v - avg).powi(2)).sum::<f64>() / values.len() as f64).sqrt()
}

fn shannon_entropy(counts: &HashMap<String, usize>) -> f64 {
    let total: usize = counts.values().sum();
    if total == 0 { return 0.0; }
    let total_f = total as f64;
    -counts.values().filter(|&&c| c > 0).map(|&c| {
        let p = c as f64 / total_f;
        p * p.log2()
    }).sum::<f64>()
}

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(28);
    let objects = &pdf.objects;

    // ── extract_compression_density ──
    {
        let obj_streams = objects.object_streams.as_deref().unwrap_or(&[]);
        let stream_objects = objects.stream_objects.as_deref().unwrap_or(&[]);
        let obj_stream_count = obj_streams.len() as f64;
        let stream_object_count = stream_objects.len() as f64;

        let mut first_offsets: Vec<f64> = Vec::new();
        let mut contained_counts: Vec<f64> = Vec::new();
        let mut single_obj_stream_count: usize = 0;

        for os in obj_streams {
            first_offsets.push(os.first_object_offset.unwrap_or(0) as f64);
            let n = os.contained_objects.as_deref().map_or(0, |c| c.len());
            contained_counts.push(n as f64);
            if n == 1 { single_obj_stream_count += 1; }
        }

        let total_contained: f64 = contained_counts.iter().sum();

        // Alphabetical order
        if !first_offsets.is_empty() {
            features.push("object_relations.extract_compression_density.avg_first_offset",
                stats::avg_f64(&first_offsets));
        } else {
            features.push("object_relations.extract_compression_density.avg_first_offset", 0.0);
        }
        features.push("object_relations.extract_compression_density.compression_density",
            if stream_object_count > 0.0 { total_contained / stream_object_count } else { 0.0 });
        if !first_offsets.is_empty() {
            features.push("object_relations.extract_compression_density.max_contained_objects",
                contained_counts.iter().cloned().fold(0.0_f64, f64::max));
        } else {
            features.push("object_relations.extract_compression_density.max_contained_objects", 0.0);
        }
        features.push("object_relations.extract_compression_density.obj_stream_count", obj_stream_count);
        features.push("object_relations.extract_compression_density.single_obj_stream_count",
            single_obj_stream_count as f64);
        if !first_offsets.is_empty() {
            features.push("object_relations.extract_compression_density.std_first_offset",
                std_dev(&first_offsets));
        } else {
            features.push("object_relations.extract_compression_density.std_first_offset", 0.0);
        }
        features.push("object_relations.extract_compression_density.stream_object_count", stream_object_count);
        features.push("object_relations.extract_compression_density.total_contained_objects", total_contained);
        if !first_offsets.is_empty() {
            features.push("object_relations.extract_compression_density.zero_first_offset_count",
                first_offsets.iter().filter(|&&v| v == 0.0).count() as f64);
        } else {
            features.push("object_relations.extract_compression_density.zero_first_offset_count", 0.0);
        }
    }

    // ── extract_generation_spread ──
    {
        let stream_objects = objects.stream_objects.as_deref().unwrap_or(&[]);
        let generations: Vec<f64> = stream_objects.iter()
            .map(|so| so.generation.unwrap_or(0) as f64)
            .collect();
        let nonzero_gen_count = generations.iter().filter(|&&g| g > 0.0).count();

        // Alphabetical order
        features.push("object_relations.extract_generation_spread.avg_generation_stream",
            if generations.is_empty() { 0.0 } else { stats::avg_f64(&generations) });
        features.push("object_relations.extract_generation_spread.max_generation_stream",
            generations.iter().cloned().fold(0.0_f64, f64::max));
        features.push("object_relations.extract_generation_spread.nonzero_gen_ratio",
            if generations.is_empty() { 0.0 } else { nonzero_gen_count as f64 / generations.len() as f64 });
        features.push("object_relations.extract_generation_spread.nonzero_generation_stream_count",
            nonzero_gen_count as f64);
    }

    // ── extract_stream_filter_analysis ──
    {
        let stream_objects = objects.stream_objects.as_deref().unwrap_or(&[]);
        let mut multi_filter_count: usize = 0;
        let mut unusual_filter_count: usize = 0;
        let mut no_filter_stream_count: usize = 0;
        let mut crypt_filter_count: usize = 0;

        for so in stream_objects {
            let filter_val = match so.filter.as_deref() {
                Some(f) if !f.is_empty() => f.to_lowercase(),
                _ => { no_filter_stream_count += 1; continue; }
            };
            // Re-iterate using owned string
            let tokens_owned: Vec<String> = filter_val.replace(',', " ").replace(';', " ")
                .split_whitespace()
                .map(|t| t.trim_start_matches('/').to_string())
                .filter(|t| !t.is_empty())
                .collect();

            if tokens_owned.len() > 1 { multi_filter_count += 1; }
            for token in &tokens_owned {
                if token == "crypt" { crypt_filter_count += 1; }
                if !STANDARD_FILTERS.contains(&token.as_str()) { unusual_filter_count += 1; }
            }
        }

        let total = stream_objects.len();

        // Alphabetical order
        features.push("object_relations.extract_stream_filter_analysis.crypt_filter_count",    crypt_filter_count as f64);
        features.push("object_relations.extract_stream_filter_analysis.multi_filter_count",    multi_filter_count as f64);
        features.push("object_relations.extract_stream_filter_analysis.multi_filter_ratio",
            if total > 0 { multi_filter_count as f64 / total as f64 } else { 0.0 });
        features.push("object_relations.extract_stream_filter_analysis.no_filter_ratio",
            if total > 0 { no_filter_stream_count as f64 / total as f64 } else { 0.0 });
        features.push("object_relations.extract_stream_filter_analysis.no_filter_stream_count",no_filter_stream_count as f64);
        features.push("object_relations.extract_stream_filter_analysis.unusual_filter_count",  unusual_filter_count as f64);
    }

    // ── extract_stream_type_combinations ──
    {
        let stream_objects = objects.stream_objects.as_deref().unwrap_or(&[]);
        let mut combo_counts: HashMap<String, usize> = HashMap::new();
        let mut null_type_count: usize = 0;
        let mut null_subtype_count: usize = 0;
        let mut type_without_subtype: usize = 0;
        let mut subtype_without_type: usize = 0;

        for so in stream_objects {
            let type_val = so.obj_type.as_deref().unwrap_or("").to_lowercase();
            let subtype_val = so.subtype.as_deref().unwrap_or("").to_lowercase();
            if type_val.is_empty()    { null_type_count += 1; }
            if subtype_val.is_empty() { null_subtype_count += 1; }
            if !type_val.is_empty() && subtype_val.is_empty() { type_without_subtype += 1; }
            if subtype_val.is_empty() == false && type_val.is_empty() { subtype_without_type += 1; }
            let key = format!("{}::{}", if type_val.is_empty() { "_" } else { &type_val },
                              if subtype_val.is_empty() { "_" } else { &subtype_val });
            *combo_counts.entry(key).or_insert(0) += 1;
        }

        // Alphabetical order
        if !combo_counts.is_empty() {
            let bins: Vec<i64> = combo_counts.keys()
                .map(|k| encoding::murmurhash_str(k, NUM_MURMURHASH_BINS) as i64)
                .collect();
            features.push("object_relations.extract_stream_type_combinations.combo_bins_avg", stats::avg_i64(&bins));
            features.push("object_relations.extract_stream_type_combinations.combo_bins_max",
                *bins.iter().max().unwrap() as f64);
            features.push("object_relations.extract_stream_type_combinations.combo_bins_mode",
                stats::mode(&bins).unwrap_or(0) as f64);
        } else {
            features.push("object_relations.extract_stream_type_combinations.combo_bins_avg", 0.0);
            features.push("object_relations.extract_stream_type_combinations.combo_bins_max", 0.0);
            features.push("object_relations.extract_stream_type_combinations.combo_bins_mode", 0.0);
        }
        features.push("object_relations.extract_stream_type_combinations.null_subtype_count",    null_subtype_count as f64);
        features.push("object_relations.extract_stream_type_combinations.null_type_count",       null_type_count as f64);
        features.push("object_relations.extract_stream_type_combinations.subtype_without_type_count",  subtype_without_type as f64);
        features.push("object_relations.extract_stream_type_combinations.type_subtype_entropy",
            shannon_entropy(&combo_counts));
        features.push("object_relations.extract_stream_type_combinations.type_without_subtype_count",  type_without_subtype as f64);
        features.push("object_relations.extract_stream_type_combinations.unique_type_subtype_combinations",
            combo_counts.len() as f64);
    }

    features
}
