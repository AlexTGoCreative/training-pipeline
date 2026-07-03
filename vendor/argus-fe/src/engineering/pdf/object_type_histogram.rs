//! Explicit per-known-type/subtype stream object histogram (category = "object_type_histogram")
//!
//! `engineering::pdf::object`'s `stream_objects` section only exposes an
//! aggregate murmurhash-bin distribution and unique counts over `/Type` and
//! `/Subtype`. This module adds explicit named counts for the well-known
//! values so specific structural shifts (e.g. an unusual number of `/XObject`
//! streams) are directly visible to the model instead of buried in a hash bin.

use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::{encoding, stats};

const NUM_MURMURHASH_BINS: u32 = 16;

const KNOWN_TYPES: &[&str] = &["xobject", "objstm", "xref", "metadata", "embeddedfile"];
const KNOWN_SUBTYPES: &[&str] = &["image", "form", "type1", "truetype", "type0", "cidfonttype2"];

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(16);
    let stream_objects = pdf.objects.stream_objects.as_deref().unwrap_or(&[]);

    let types: Vec<String> = stream_objects.iter()
        .filter_map(|so| so.obj_type.as_deref())
        .map(|t| t.trim().to_lowercase())
        .collect();
    let subtypes: Vec<String> = stream_objects.iter()
        .filter_map(|so| so.subtype.as_deref())
        .map(|s| s.trim().to_lowercase())
        .collect();

    let all_type_subtype: Vec<String> = types.iter().chain(subtypes.iter()).cloned().collect();
    let (combo_bins_avg, combo_bins_mode) = if !all_type_subtype.is_empty() {
        let bins: Vec<i64> = all_type_subtype.iter()
            .map(|s| encoding::murmurhash_str(s, NUM_MURMURHASH_BINS) as i64)
            .collect();
        (stats::avg_i64(&bins), stats::mode(&bins).unwrap_or(0) as f64)
    } else {
        (0.0, 0.0)
    };

    for known in KNOWN_TYPES {
        let count = types.iter().filter(|t| t.as_str() == *known).count() as f64;
        features.push_owned(format!("object_type_histogram.extract_known_type_counts.{}_count", known), count);
    }
    for known in KNOWN_SUBTYPES {
        let count = subtypes.iter().filter(|s| s.as_str() == *known).count() as f64;
        features.push_owned(format!("object_type_histogram.extract_known_subtype_counts.{}_count", known), count);
    }

    let known_type_hits = KNOWN_TYPES.iter().map(|k| types.iter().filter(|t| t.as_str() == *k).count()).sum::<usize>();
    let unknown_type_count = types.len().saturating_sub(known_type_hits) as f64;

    features.push("object_type_histogram.extract_summary.combo_bins_avg", combo_bins_avg);
    features.push("object_type_histogram.extract_summary.combo_bins_mode", combo_bins_mode);
    features.push("object_type_histogram.extract_summary.has_multiple_types",
        if types.iter().collect::<std::collections::HashSet<_>>().len() > 1 { 1.0 } else { 0.0 });
    features.push("object_type_histogram.extract_summary.unknown_type_count", unknown_type_count);

    features
}
