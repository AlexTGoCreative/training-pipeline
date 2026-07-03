//! Cross-reference table relational analysis (category = "xref_relations")
//!
//! Complements basic xref features with byte-offset ordering, section layout
//! imbalance, and object-ID coverage signals.

use std::collections::HashSet;
use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::{math, stats};

fn std_dev(values: &[f64]) -> f64 {
    if values.len() < 2 { return 0.0; }
    let avg = values.iter().sum::<f64>() / values.len() as f64;
    (values.iter().map(|v| (v - avg).powi(2)).sum::<f64>() / values.len() as f64).sqrt()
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

fn extract_entry_offsets(pdf: &PDFData) -> impl Iterator<Item = (&'static str, f64)> {
    let xref = &pdf.xref;
    let large_threshold: u32 = 100 * 1024 * 1024;

    let mut in_use_offsets: Vec<u64> = Vec::new();
    let mut zero_offset_in_use: usize = 0;
    let mut large_offset_count: usize = 0;

    for section in xref.sections.as_deref().unwrap_or(&[]) {
        for entry in section.entries.as_deref().unwrap_or(&[]) {
            let offset = entry.offset.unwrap_or(0);
            if entry.in_use {
                in_use_offsets.push(offset as u64);
                if offset == 0 { zero_offset_in_use += 1; }
                if offset > large_threshold { large_offset_count += 1; }
            }
        }
    }

    // Compute all values up front
    let avg_offset;
    let max_offset;
    let max_offset_log;
    let offset_std;
    let offset_range;
    let sorted_offset_ratio;
    let duplicate_offset_count;

    if !in_use_offsets.is_empty() {
        let floats: Vec<f64> = in_use_offsets.iter().map(|&v| v as f64).collect();
        avg_offset = stats::avg_f64(&floats);
        let max_off = *in_use_offsets.iter().max().unwrap() as f64;
        let min_off = *in_use_offsets.iter().min().unwrap() as f64;
        max_offset = max_off;
        max_offset_log = math::log_f64(max_off + 1.0, 10.0);
        offset_std = std_dev(&floats);
        offset_range = max_off - min_off;
        let monotone = in_use_offsets.windows(2).filter(|w| w[1] > w[0]).count();
        let total_pairs = in_use_offsets.len().saturating_sub(1);
        sorted_offset_ratio = if total_pairs > 0 { monotone as f64 / total_pairs as f64 } else { 1.0 };
        let mut seen: HashSet<u64> = HashSet::new();
        let mut dups: usize = 0;
        for &off in &in_use_offsets {
            if !seen.insert(off) { dups += 1; }
        }
        duplicate_offset_count = dups as f64;
    } else {
        avg_offset = 0.0;
        max_offset = 0.0;
        max_offset_log = 0.0;
        offset_std = 0.0;
        offset_range = 0.0;
        sorted_offset_ratio = 1.0;
        duplicate_offset_count = 0.0;
    }

    // Return as array of tuples (static str, f64) - alphabetically ordered
    [
        ("xref_relations.extract_entry_offsets.avg_offset", avg_offset),
        ("xref_relations.extract_entry_offsets.duplicate_offset_count", duplicate_offset_count),
        ("xref_relations.extract_entry_offsets.large_offset_count", large_offset_count as f64),
        ("xref_relations.extract_entry_offsets.max_offset", max_offset),
        ("xref_relations.extract_entry_offsets.max_offset_log", max_offset_log),
        ("xref_relations.extract_entry_offsets.offset_range", offset_range),
        ("xref_relations.extract_entry_offsets.offset_std", offset_std),
        ("xref_relations.extract_entry_offsets.sorted_offset_ratio", sorted_offset_ratio),
        ("xref_relations.extract_entry_offsets.zero_offset_in_use_count", zero_offset_in_use as f64),
    ].into_iter()
}

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(22);
    let xref = &pdf.xref;

    // ── extract_entry_offsets ──
    for (name, val) in extract_entry_offsets(pdf) {
        features.push(name, val);
    }

    // ── extract_section_distribution ──
    let mut section_sizes: Vec<f64> = Vec::new();
    let mut start_ids: Vec<f64> = Vec::new();

    for section in xref.sections.as_deref().unwrap_or(&[]) {
        start_ids.push(section.start_id as f64);
        let entries = section.entries.as_deref().unwrap_or(&[]);
        section_sizes.push(entries.len() as f64);
    }

    let total_entries: f64 = section_sizes.iter().sum();
    let total_size = xref.total_size as f64;

    // Compute values that depend on start_ids
    let min_start_id;
    let max_start_id;
    let start_id_std;
    let max_id_gap;
    let avg_id_gap;

    if !start_ids.is_empty() {
        let mut sorted_ids = start_ids.clone();
        sorted_ids.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        min_start_id = sorted_ids[0];
        max_start_id = *sorted_ids.last().unwrap();
        start_id_std = std_dev(&start_ids);
        let gaps: Vec<f64> = sorted_ids.windows(2).map(|w| (w[1] - w[0]).abs()).collect();
        max_id_gap = gaps.iter().cloned().fold(0.0_f64, f64::max);
        avg_id_gap = if gaps.is_empty() { 0.0 } else { stats::avg_f64(&gaps) };
    } else {
        min_start_id = 0.0;
        max_start_id = 0.0;
        start_id_std = 0.0;
        max_id_gap = 0.0;
        avg_id_gap = 0.0;
    }

    // Compute values that depend on section_sizes
    let section_size_std;
    let section_gini_coeff;
    let sparse_section_count;
    let avg_section_size;
    let max_section_size;

    if !section_sizes.is_empty() {
        section_size_std = std_dev(&section_sizes);
        section_gini_coeff = gini(&section_sizes);
        sparse_section_count = section_sizes.iter().filter(|&&s| s < 5.0).count() as f64;
        avg_section_size = stats::avg_f64(&section_sizes);
        max_section_size = section_sizes.iter().cloned().fold(0.0_f64, f64::max);
    } else {
        section_size_std = 0.0;
        section_gini_coeff = 0.0;
        sparse_section_count = 0.0;
        avg_section_size = 0.0;
        max_section_size = 0.0;
    }

    // Push all features in alphabetical order
    features.push("xref_relations.extract_section_distribution.avg_id_gap", avg_id_gap);
    features.push("xref_relations.extract_section_distribution.avg_section_size", avg_section_size);
    features.push("xref_relations.extract_section_distribution.id_coverage_ratio",
        if total_size > 0.0 { total_entries / total_size } else { 0.0 });
    features.push("xref_relations.extract_section_distribution.max_id_gap", max_id_gap);
    features.push("xref_relations.extract_section_distribution.max_section_size", max_section_size);
    features.push("xref_relations.extract_section_distribution.max_start_id", max_start_id);
    features.push("xref_relations.extract_section_distribution.min_start_id", min_start_id);
    features.push("xref_relations.extract_section_distribution.section_count", section_sizes.len() as f64);
    features.push("xref_relations.extract_section_distribution.section_gini_coeff", section_gini_coeff);
    features.push("xref_relations.extract_section_distribution.section_size_std", section_size_std);
    features.push("xref_relations.extract_section_distribution.sparse_section_count", sparse_section_count);
    features.push("xref_relations.extract_section_distribution.start_id_std", start_id_std);
    features.push("xref_relations.extract_section_distribution.uncovered_id_count",
        (total_size - total_entries).max(0.0));

    features
}
