//! Per-page resource name diversity and distribution (category = "page_resources")

use std::collections::{HashMap, HashSet};

use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::{encoding, stats};

const NUM_MURMURHASH_BINS: u32 = 16;

fn std_dev_int(counts: &[usize]) -> f64 {
    if counts.len() < 2 { return 0.0; }
    let avg = counts.iter().sum::<usize>() as f64 / counts.len() as f64;
    (counts.iter().map(|&v| (v as f64 - avg).powi(2)).sum::<f64>() / counts.len() as f64).sqrt()
}

fn name_entropy(names: &[String]) -> f64 {
    if names.is_empty() { return 0.0; }
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for n in names { *counts.entry(n.as_str()).or_insert(0) += 1; }
    let total = names.len() as f64;
    -counts.values().filter(|&&c| c > 0).map(|&c| { let p = c as f64 / total; p * p.log2() }).sum::<f64>()
}

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(44);
    let page_details = pdf.structure.pages.page_details.as_deref().unwrap_or(&[]);

    // ── extract_extgstate_stats ──
    {
        let mut counts: Vec<usize> = Vec::new();
        let mut all_names: Vec<String> = Vec::new();

        for page in page_details {
            let res = &page.resources;
            let names: Vec<String> = res.ext_gstate.as_deref().unwrap_or(&[])
                .iter().filter(|n| !n.is_empty()).map(|n| n.to_lowercase()).collect();
            counts.push(names.len());
            all_names.extend(names);
        }

        // Alphabetical order: extgstate_* features first, then name_*, then pages_with_*
        features.push("page_resources.extract_extgstate_stats.extgstate_avg",
            if counts.is_empty() { 0.0 } else { counts.iter().sum::<usize>() as f64 / counts.len() as f64 });
        features.push("page_resources.extract_extgstate_stats.extgstate_max",  counts.iter().copied().max().unwrap_or(0) as f64);
        if !all_names.is_empty() {
            let bins: Vec<u32> = all_names.iter().map(|n| encoding::murmurhash_str(n, NUM_MURMURHASH_BINS)).collect();
            features.push("page_resources.extract_extgstate_stats.extgstate_name_bins_avg",
                bins.iter().sum::<u32>() as f64 / bins.len() as f64);
            features.push("page_resources.extract_extgstate_stats.extgstate_name_bins_max",
                *bins.iter().max().unwrap_or(&0) as f64);
            features.push("page_resources.extract_extgstate_stats.extgstate_name_bins_mode",
                stats::mode(&bins).unwrap_or(0) as f64);
            features.push("page_resources.extract_extgstate_stats.extgstate_name_entropy", name_entropy(&all_names));
        } else {
            for k in &["extgstate_name_bins_avg","extgstate_name_bins_max","extgstate_name_bins_mode",
                       "extgstate_name_entropy"] {
                features.push_owned(format!("page_resources.extract_extgstate_stats.{}", k), 0.0);
            }
        }
        features.push("page_resources.extract_extgstate_stats.extgstate_per_page_gini", {
            let vals: Vec<f64> = counts.iter().map(|&v| v as f64).collect();
            gini(&vals)
        });
        features.push("page_resources.extract_extgstate_stats.extgstate_std",  std_dev_int(&counts));
        features.push("page_resources.extract_extgstate_stats.extgstate_total", counts.iter().sum::<usize>() as f64);
        if !all_names.is_empty() {
            features.push("page_resources.extract_extgstate_stats.extgstate_unique_name_count",
                all_names.iter().collect::<HashSet<_>>().len() as f64);
        } else {
            features.push("page_resources.extract_extgstate_stats.extgstate_unique_name_count", 0.0);
        }
        features.push("page_resources.extract_extgstate_stats.pages_with_extgstate_count",
            counts.iter().filter(|&&v| v > 0).count() as f64);
    }

    // ── extract_font_resource_distribution ──
    {
        let mut all_names: Vec<String> = Vec::new();
        let mut counts: Vec<usize> = Vec::new();

        for page in page_details {
            let names: Vec<String> = page.resources.fonts.as_deref().unwrap_or(&[])
                .iter().filter(|n| !n.is_empty()).map(|n| n.to_lowercase()).collect();
            counts.push(names.len());
            all_names.extend(names);
        }

        // Alphabetical order
        features.push("page_resources.extract_font_resource_distribution.avg_font_resource_per_page",
            if counts.is_empty() { 0.0 } else { counts.iter().sum::<usize>() as f64 / counts.len() as f64 });
        if !all_names.is_empty() {
            let bins: Vec<u32> = all_names.iter().map(|n| encoding::murmurhash_str(n, NUM_MURMURHASH_BINS)).collect();
            features.push("page_resources.extract_font_resource_distribution.font_resource_name_bins_avg",
                bins.iter().sum::<u32>() as f64 / bins.len() as f64);
            features.push("page_resources.extract_font_resource_distribution.font_resource_name_bins_max",
                *bins.iter().max().unwrap_or(&0) as f64);
            features.push("page_resources.extract_font_resource_distribution.font_resource_name_bins_mode",
                stats::mode(&bins).unwrap_or(0) as f64);
        } else {
            for k in &["font_resource_name_bins_avg","font_resource_name_bins_max","font_resource_name_bins_mode"] {
                features.push_owned(format!("page_resources.extract_font_resource_distribution.{}", k), 0.0);
            }
        }
        features.push("page_resources.extract_font_resource_distribution.font_resource_name_entropy", name_entropy(&all_names));
        features.push("page_resources.extract_font_resource_distribution.font_resource_name_unique_count",
            all_names.iter().collect::<HashSet<_>>().len() as f64);
        features.push("page_resources.extract_font_resource_distribution.std_font_resource_per_page", std_dev_int(&counts));
    }

    // ── extract_pattern_stats ──
    {
        let mut counts: Vec<usize> = Vec::new();
        let mut all_names: Vec<String> = Vec::new();

        for page in page_details {
            let names: Vec<String> = page.resources.patterns.as_deref().unwrap_or(&[])
                .iter().filter(|n| !n.is_empty()).map(|n| n.to_lowercase()).collect();
            counts.push(names.len());
            all_names.extend(names);
        }

        // Alphabetical order
        features.push("page_resources.extract_pattern_stats.pages_with_patterns", counts.iter().filter(|&&v| v > 0).count() as f64);
        if !all_names.is_empty() {
            let bins: Vec<u32> = all_names.iter().map(|n| encoding::murmurhash_str(n, NUM_MURMURHASH_BINS)).collect();
            features.push("page_resources.extract_pattern_stats.pattern_name_bins_avg",
                bins.iter().sum::<u32>() as f64 / bins.len() as f64);
            features.push("page_resources.extract_pattern_stats.pattern_name_bins_max",
                *bins.iter().max().unwrap_or(&0) as f64);
            features.push("page_resources.extract_pattern_stats.pattern_name_bins_mode",
                stats::mode(&bins).unwrap_or(0) as f64);
            features.push("page_resources.extract_pattern_stats.pattern_unique_name_count",
                all_names.iter().collect::<HashSet<_>>().len() as f64);
        } else {
            for k in &["pattern_name_bins_avg","pattern_name_bins_max","pattern_name_bins_mode","pattern_unique_name_count"] {
                features.push_owned(format!("page_resources.extract_pattern_stats.{}", k), 0.0);
            }
        }
        features.push("page_resources.extract_pattern_stats.patterns_avg",
            if counts.is_empty() { 0.0 } else { counts.iter().sum::<usize>() as f64 / counts.len() as f64 });
        features.push("page_resources.extract_pattern_stats.patterns_max",  counts.iter().copied().max().unwrap_or(0) as f64);
        features.push("page_resources.extract_pattern_stats.patterns_std",  std_dev_int(&counts));
        features.push("page_resources.extract_pattern_stats.patterns_total", counts.iter().sum::<usize>() as f64);
    }

    // ── extract_xobject_diversity ──
    {
        let mut all_names: Vec<String> = Vec::new();
        let mut page_name_sets: Vec<HashSet<String>> = Vec::new();

        for page in page_details {
            let names: Vec<String> = page.resources.xobjects.as_deref().unwrap_or(&[])
                .iter().filter(|n| !n.is_empty()).map(|n| n.to_lowercase()).collect();
            page_name_sets.push(names.iter().cloned().collect());
            all_names.extend(names);
        }

        let unique_names: HashSet<&String> = all_names.iter().collect();

        // Alphabetical order
        features.push("page_resources.extract_xobject_diversity.total_xobject_references", all_names.len() as f64);
        features.push("page_resources.extract_xobject_diversity.unique_xobject_names", unique_names.len() as f64);
        if !all_names.is_empty() {
            let bins: Vec<u32> = all_names.iter().map(|n| encoding::murmurhash_str(n, NUM_MURMURHASH_BINS)).collect();
            features.push("page_resources.extract_xobject_diversity.xobject_name_bins_avg",
                bins.iter().sum::<u32>() as f64 / bins.len() as f64);
            features.push("page_resources.extract_xobject_diversity.xobject_name_bins_max",
                *bins.iter().max().unwrap_or(&0) as f64);
            features.push("page_resources.extract_xobject_diversity.xobject_name_bins_mode",
                stats::mode(&bins).unwrap_or(0) as f64);
        } else {
            for k in &["xobject_name_bins_avg","xobject_name_bins_max","xobject_name_bins_mode"] {
                features.push_owned(format!("page_resources.extract_xobject_diversity.{}", k), 0.0);
            }
        }
        features.push("page_resources.extract_xobject_diversity.xobject_name_entropy", name_entropy(&all_names));
        if !unique_names.is_empty() {
            let reuse_count = unique_names.iter().filter(|name| {
                page_name_sets.iter().filter(|ps| ps.contains(*name as &String)).count() > 1
            }).count();
            features.push("page_resources.extract_xobject_diversity.xobject_name_reuse_ratio",
                reuse_count as f64 / unique_names.len() as f64);
        } else {
            features.push("page_resources.extract_xobject_diversity.xobject_name_reuse_ratio", 0.0);
        }
    }

    features
}

fn gini(values: &[f64]) -> f64 {
    if values.is_empty() { return 0.0; }
    let total: f64 = values.iter().sum();
    if total == 0.0 { return 0.0; }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = sorted.len() as f64;
    let rank_weighted: f64 = sorted.iter().enumerate().map(|(i, &v)| (i + 1) as f64 * v).sum();
    (2.0 * rank_weighted) / (n * total) - (n + 1.0) / n
}
