//! Explicit per-known-filter stream flags (category = "filter_flags_ext")
//!
//! `engineering::pdf::object`'s `stream_objects` section only exposes
//! `has_flatedecode` and an aggregate unique-filter count. This module
//! explodes every stream's `/Filter` value into present+count pairs for all
//! well-known PDF stream filters, across ALL streams (not just images, which
//! `engineering::pdf::images` already covers separately).

use crate::extractor::FeatureVector;
use argus_parser::PDFData;

const KNOWN_FILTERS: &[&str] = &[
    "asciihexdecode", "ascii85decode", "lzwdecode", "runlengthdecode",
    "ccittfaxdecode", "jbig2decode", "dctdecode", "jpxdecode", "crypt", "flatedecode",
];

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(22);
    let stream_objects = pdf.objects.stream_objects.as_deref().unwrap_or(&[]);

    let filters: Vec<String> = stream_objects.iter()
        .filter_map(|so| so.filter.as_deref())
        .map(|f| f.trim().to_lowercase())
        .collect();

    let total = filters.len() as f64;
    let no_filter_count = stream_objects.iter()
        .filter(|so| so.filter.as_deref().map(|f| f.trim().is_empty()).unwrap_or(true))
        .count() as f64;

    for known in KNOWN_FILTERS {
        let count = filters.iter().filter(|f| f.as_str() == *known).count() as f64;
        features.push_owned(format!("filter_flags_ext.extract_filter_flags.has_{}", known),
            if count > 0.0 { 1.0 } else { 0.0 });
        features.push_owned(format!("filter_flags_ext.extract_filter_flags.{}_count", known), count);
    }

    features.push("filter_flags_ext.extract_filter_flags.no_filter_count", no_filter_count);
    features.push("filter_flags_ext.extract_filter_flags.no_filter_ratio",
        if total + no_filter_count > 0.0 { no_filter_count / (total + no_filter_count) } else { 0.0 });

    features
}
