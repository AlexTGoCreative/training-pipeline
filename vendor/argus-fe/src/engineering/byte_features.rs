//! Byte-level feature extraction
//!
//! Replicates the Python byte_features.py exactly.
//! 35 features total, pushed in the same insertion order as Python.

use crate::extractor::FeatureVector;
use argus_parser::ParseResult;
use argus_parser::toolkit::stats;
use once_cell::sync::Lazy;

const TOP_K: usize = 10;

static HIST_TOP_NAMES: Lazy<[String; TOP_K]> = Lazy::new(|| {
    std::array::from_fn(|i| format!("byte_features.histogram.top_{}", i))
});

static ENT_TOP_NAMES: Lazy<[String; TOP_K]> = Lazy::new(|| {
    std::array::from_fn(|i| format!("byte_features.entropy_histogram.top_{}", i))
});

/// Extract byte-level features.
pub fn extract(result: &ParseResult) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(35);

    let Some(bf) = &result.byte_features else {
        emit_zeros(&mut features);
        return features;
    };

    let hist = &bf.histogram;
    let ent = &bf.entropy_histogram;

    // Compute histogram values
    let (hist_file_size, hist_top, hist_stats) = if !hist.is_empty() {
        let file_size = hist.get(0).copied().unwrap_or(0.0);
        let bins = if hist.len() > 1 { &hist[1..hist.len().min(257)] } else { &hist[hist.len()..] };
        let top = stats::top_k_f64(bins, TOP_K);
        let stats_map: Vec<(&str, f64)> = vec![
            ("kurtosis", hist.get(265).copied().unwrap_or(0.0)),
            ("max", hist.get(261).copied().unwrap_or(0.0)),
            ("mean", hist.get(257).copied().unwrap_or(0.0)),
            ("median", hist.get(259).copied().unwrap_or(0.0)),
            ("min", hist.get(260).copied().unwrap_or(0.0)),
            ("q1", hist.get(262).copied().unwrap_or(0.0)),
            ("q3", hist.get(263).copied().unwrap_or(0.0)),
            ("skewness", hist.get(264).copied().unwrap_or(0.0)),
            ("std", hist.get(258).copied().unwrap_or(0.0)),
        ];
        (file_size, top, stats_map)
    } else {
        (0.0, vec![], vec![
            ("kurtosis", 0.0),
            ("max", 0.0),
            ("mean", 0.0),
            ("median", 0.0),
            ("min", 0.0),
            ("q1", 0.0),
            ("q3", 0.0),
            ("skewness", 0.0),
            ("std", 0.0),
        ])
    };

    // Compute entropy histogram values
    let (ent_top, ent_stats) = if !ent.is_empty() {
        let matrix = if ent.len() >= 256 { &ent[..256] } else { ent.as_slice() };
        let top = stats::top_k_f64(matrix, TOP_K);
        let stats_map: Vec<(&str, f64)> = vec![
            ("max", ent.get(258).copied().unwrap_or(0.0)),
            ("mean", ent.get(256).copied().unwrap_or(0.0)),
            ("min", ent.get(259).copied().unwrap_or(0.0)),
            ("std", ent.get(257).copied().unwrap_or(0.0)),
        ];
        (top, stats_map)
    } else {
        (vec![], vec![
            ("max", 0.0),
            ("mean", 0.0),
            ("min", 0.0),
            ("std", 0.0),
        ])
    };

    // Push features in alphabetical order
    features.push("byte_features.entropy.shannon_entropy", bf.shannon_entropy);
    
    for &(name, value) in &ent_stats {
        features.push_owned(format!("byte_features.entropy_histogram.{}", name), value);
    }
    for i in 0..TOP_K {
        features.push(&ENT_TOP_NAMES[i], ent_top.get(i).copied().unwrap_or(0.0));
    }
    
    features.push("byte_features.histogram.file_size", hist_file_size);
    for &(name, value) in &hist_stats {
        features.push_owned(format!("byte_features.histogram.{}", name), value);
    }
    for i in 0..TOP_K {
        features.push(&HIST_TOP_NAMES[i], hist_top.get(i).copied().unwrap_or(0.0));
    }

    features
}

fn emit_zeros(features: &mut FeatureVector) {
    features.push("byte_features.entropy.shannon_entropy", 0.0);
    for name in &["max", "mean", "min", "std"] {
        features.push_owned(format!("byte_features.entropy_histogram.{}", name), 0.0);
    }
    for i in 0..TOP_K {
        features.push(&ENT_TOP_NAMES[i], 0.0);
    }
    features.push("byte_features.histogram.file_size", 0.0);
    for name in &["kurtosis", "max", "mean", "median", "min", "q1", "q3", "skewness", "std"] {
        features.push_owned(format!("byte_features.histogram.{}", name), 0.0);
    }
    for i in 0..TOP_K {
        features.push(&HIST_TOP_NAMES[i], 0.0);
    }
}
