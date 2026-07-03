//! PE Section feature extraction
//!
//! Extracts features from PE sections via two sub-functions:
//! - section_table_info: names, sizes, structural anomalies
//! - section_characteristics_info: permission flags, content types

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::toolkit::{encoding, stats};
use std::collections::HashSet;

const NUM_MURMURHASH_BINS: u32 = 16;

// Standard section names produced by known compilers/linkers
const KNOWN_SECTION_NAMES: &[&str] = &[
    ".text", ".code",
    ".data",
    ".rdata", ".rodata",
    ".bss",
    ".rsrc",
    ".reloc",
    ".edata",
    ".idata",
    ".tls",
    ".pdata",
    ".xdata",
    ".debug",
    ".crt",
    ".gfids", ".00cfg",
    ".retplne",
    ".didat",
    ".textbss",
    ".mrdata",
    ".orpc",
    ".ndata",
    ".sxdata",
    ".voltbl",
    "_RDATA",
    "PAGE",
    "INIT",
];

// Known section characteristics flag name strings
const KNOWN_SECTION_CHARACTERISTICS: &[&str] = &[
    "CNT_CODE",
    "CNT_INITIALIZED_DATA",
    "CNT_UNINITIALIZED_DATA",
    "LNK_OTHER",
    "LNK_INFO",
    "LNK_REMOVE",
    "LNK_COMDAT",
    "LNK_NRELOC_OVFL",
    "GPREL",
    "MEM_PURGEABLE",
    "MEM_LOCKED",
    "MEM_PRELOAD",
    "MEM_DISCARDABLE",
    "MEM_NOT_CACHED",
    "MEM_NOT_PAGED",
    "MEM_SHARED",
    "MEM_EXECUTE",
    "MEM_READ",
    "MEM_WRITE",
];

/// Extract section features from PE data.
/// Replicates Python SectionsAggregator exactly (section_table_info + section_characteristics_info).
pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(39);
    // Python FeatureAggregator sorts functions alphabetically:
    // "section_characteristics_info" < "section_table_info"
    extract_section_characteristics_info(pe_data, &mut features);
    extract_section_table_info(pe_data, &mut features);
    features
}

/// Replicates Python extract_section_table_info()
fn extract_section_table_info(pe_data: &PEData, features: &mut FeatureVector) {
    let sections = &pe_data.sections;
    let num = sections.len();

    // num_sections collected here, pushed later in alphabetical order
    let mut known_count = 0usize;
    let mut unknown_names: Vec<String> = Vec::new();
    let mut empty_name_count = 0usize;
    let mut unique_names: HashSet<&str> = HashSet::new();

    for s in sections {
        match &s.name {
            None => {
                empty_name_count += 1;
            }
            Some(name) => {
                let trimmed = name.trim();
                if trimmed.is_empty() {
                    empty_name_count += 1;
                } else {
                    unique_names.insert(trimmed);
                    if KNOWN_SECTION_NAMES.iter().any(|&k| k == trimmed) {
                        known_count += 1;
                    } else {
                        unknown_names.push(trimmed.to_string());
                    }
                }
            }
        }
    }

    let unique_name_count = unique_names.len();

let virtual_sizes: Vec<i64> = sections.iter()
        .map(|s| s.virtual_size.unwrap_or(0) as i64)
        .collect();
    let raw_sizes: Vec<i64> = sections.iter()
        .map(|s| s.sizeof_raw_data.unwrap_or(0) as i64)
        .collect();

    let total_virtual: i64 = virtual_sizes.iter().sum();
    let total_raw: i64 = raw_sizes.iter().sum();

    let raw_to_virtual_ratio = if total_virtual > 0 {
        total_raw as f64 / total_virtual as f64
    } else {
        0.0
    };

    let zero_raw_size_count = raw_sizes.iter().filter(|&&r| r == 0).count();

    let oversized_virtual_count = virtual_sizes.iter().zip(raw_sizes.iter())
        .filter(|&(&v, &r)| r > 0 && v > r * 2)
        .count();

    let ratios: Vec<f64> = virtual_sizes.iter().zip(raw_sizes.iter())
        .filter(|&(_, &r)| r > 0)
        .map(|(&v, &r)| v as f64 / r as f64)
        .collect();
    let max_section_ratio = if ratios.is_empty() { 0.0 } else { ratios.iter().cloned().fold(f64::NEG_INFINITY, f64::max) };

    let virtual_only_count = virtual_sizes.iter().zip(raw_sizes.iter())
        .filter(|&(&v, &r)| v > 0 && r == 0)
        .count();

    let has_relocations = sections.iter().any(|s| s.numberof_relocations.unwrap_or(0) > 0);
    let has_line_numbers = sections.iter().any(|s| s.numberof_line_numbers.unwrap_or(0) > 0);

    let (unknown_name_bins_avg, unknown_name_bins_max, unknown_name_bins_mode) = if !unknown_names.is_empty() {
        let unknown_bins: Vec<i64> = unknown_names.iter()
            .map(|n| encoding::murmurhash_str(n, NUM_MURMURHASH_BINS) as i64)
            .collect();
        (
            stats::avg_i64(&unknown_bins),
            *unknown_bins.iter().max().unwrap_or(&0) as f64,
            stats::mode(&unknown_bins).unwrap_or(0) as f64,
        )
    } else {
        (0.0, 0.0, 0.0)
    };

    // Alphabetical order (matches Python FeatureAggregator sorted dict output)
    features.push("sections.section_table_info.avg_raw_size", if num > 0 { stats::avg_i64(&raw_sizes) } else { 0.0 });
    features.push("sections.section_table_info.avg_virtual_size", if num > 0 { stats::avg_i64(&virtual_sizes) } else { 0.0 });
    features.push("sections.section_table_info.empty_name_count", empty_name_count as f64);
    features.push("sections.section_table_info.has_line_numbers", if has_line_numbers { 1.0 } else { 0.0 });
    features.push("sections.section_table_info.has_relocations", if has_relocations { 1.0 } else { 0.0 });
    features.push("sections.section_table_info.known_name_count", known_count as f64);
    features.push("sections.section_table_info.max_raw_size", if num > 0 { *raw_sizes.iter().max().unwrap_or(&0) as f64 } else { 0.0 });
    features.push("sections.section_table_info.max_section_ratio", max_section_ratio);
    features.push("sections.section_table_info.max_virtual_size", if num > 0 { *virtual_sizes.iter().max().unwrap_or(&0) as f64 } else { 0.0 });
    features.push("sections.section_table_info.num_sections", num as f64);
    features.push("sections.section_table_info.oversized_virtual_count", oversized_virtual_count as f64);
    features.push("sections.section_table_info.raw_to_virtual_ratio", raw_to_virtual_ratio);
    features.push("sections.section_table_info.total_raw_size", total_raw as f64);
    features.push("sections.section_table_info.total_virtual_size", total_virtual as f64);
    features.push("sections.section_table_info.unique_name_count", unique_name_count as f64);
    features.push("sections.section_table_info.unknown_name_bins_avg", unknown_name_bins_avg);
    features.push("sections.section_table_info.unknown_name_bins_max", unknown_name_bins_max);
    features.push("sections.section_table_info.unknown_name_bins_mode", unknown_name_bins_mode);
    features.push("sections.section_table_info.unknown_name_count", unknown_names.len() as f64);
    features.push("sections.section_table_info.virtual_only_count", virtual_only_count as f64);
    features.push("sections.section_table_info.zero_raw_size_count", zero_raw_size_count as f64);
}

/// Replicates Python extract_section_characteristics_info()
fn extract_section_characteristics_info(pe_data: &PEData, features: &mut FeatureVector) {
    let sections = &pe_data.sections;
    let num = sections.len();

    let mut executable_count = 0usize;
    let mut writable_count = 0usize;
    let mut readable_count = 0usize;
    let mut writable_executable_count = 0usize;
    let mut code_section_count = 0usize;
    let mut data_section_count = 0usize;
    let mut uninit_data_count = 0usize;
    let mut shared_count = 0usize;
    let mut discardable_count = 0usize;
    let mut not_paged_count = 0usize;
    let mut not_cached_count = 0usize;

    let mut all_char_counts: Vec<i64> = Vec::with_capacity(num);
    let mut all_unknown_bins: Vec<i64> = Vec::new();

    for s in sections {
        let char_list = &s.characteristics_list;

        let is_exec = char_list.iter().any(|&c| c == "MEM_EXECUTE");
        let is_write = char_list.iter().any(|&c| c == "MEM_WRITE");
        let is_read = char_list.iter().any(|&c| c == "MEM_READ");

        if is_exec { executable_count += 1; }
        if is_write { writable_count += 1; }
        if is_read { readable_count += 1; }
        if is_exec && is_write { writable_executable_count += 1; }

        if char_list.iter().any(|&c| c == "CNT_CODE") { code_section_count += 1; }
        if char_list.iter().any(|&c| c == "CNT_INITIALIZED_DATA") { data_section_count += 1; }
        if char_list.iter().any(|&c| c == "CNT_UNINITIALIZED_DATA") { uninit_data_count += 1; }
        if char_list.iter().any(|&c| c == "MEM_SHARED") { shared_count += 1; }
        if char_list.iter().any(|&c| c == "MEM_DISCARDABLE") { discardable_count += 1; }
        if char_list.iter().any(|&c| c == "MEM_NOT_PAGED") { not_paged_count += 1; }
        if char_list.iter().any(|&c| c == "MEM_NOT_CACHED") { not_cached_count += 1; }

        for &c in char_list {
            if !KNOWN_SECTION_CHARACTERISTICS.iter().any(|&k| k == c) {
                all_unknown_bins.push(encoding::murmurhash_str(c, NUM_MURMURHASH_BINS) as i64);
            }
        }
        all_char_counts.push(char_list.len() as i64);
    }

    // Alphabetical order (matches Python FeatureAggregator sorted dict output)
    features.push("sections.section_characteristics_info.avg_characteristics_count", if !all_char_counts.is_empty() { stats::avg_i64(&all_char_counts) } else { 0.0 });
    features.push("sections.section_characteristics_info.code_section_count", code_section_count as f64);
    features.push("sections.section_characteristics_info.data_section_count", data_section_count as f64);
    features.push("sections.section_characteristics_info.discardable_count", discardable_count as f64);
    features.push("sections.section_characteristics_info.executable_count", executable_count as f64);
    features.push("sections.section_characteristics_info.executable_ratio", if num > 0 { executable_count as f64 / num as f64 } else { 0.0 });
    features.push("sections.section_characteristics_info.max_characteristics_count", if !all_char_counts.is_empty() { *all_char_counts.iter().max().unwrap_or(&0) as f64 } else { 0.0 });
    features.push("sections.section_characteristics_info.not_cached_count", not_cached_count as f64);
    features.push("sections.section_characteristics_info.not_paged_count", not_paged_count as f64);
    features.push("sections.section_characteristics_info.readable_count", readable_count as f64);
    features.push("sections.section_characteristics_info.shared_count", shared_count as f64);
    features.push("sections.section_characteristics_info.total_unknown_characteristics", all_unknown_bins.len() as f64);
    features.push("sections.section_characteristics_info.uninit_data_count", uninit_data_count as f64);

    let (unknown_char_bins_avg, unknown_char_bins_max, unknown_char_bins_mode) = if !all_unknown_bins.is_empty() {
        (
            stats::avg_i64(&all_unknown_bins),
            *all_unknown_bins.iter().max().unwrap_or(&0) as f64,
            stats::mode(&all_unknown_bins).unwrap_or(0) as f64,
        )
    } else {
        (0.0, 0.0, 0.0)
    };
    features.push("sections.section_characteristics_info.unknown_char_bins_avg", unknown_char_bins_avg);
    features.push("sections.section_characteristics_info.unknown_char_bins_max", unknown_char_bins_max);
    features.push("sections.section_characteristics_info.unknown_char_bins_mode", unknown_char_bins_mode);
    features.push("sections.section_characteristics_info.writable_count", writable_count as f64);
    features.push("sections.section_characteristics_info.writable_executable_count", writable_executable_count as f64);
}
