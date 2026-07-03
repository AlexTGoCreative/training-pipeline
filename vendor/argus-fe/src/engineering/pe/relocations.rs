//! Base relocation feature extraction for PE files
//!
//! Replicates the Python implementation exactly.
//! Extracts features from PE base relocation table.
//! Relocations allow the executable to be loaded at different addresses.

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::toolkit::{encoding, math, stats};
use std::collections::HashMap;

// Standard relocation types in PE
const KNOWN_RELOCATION_TYPES: &[&str] = &[
    "ABS",           // no relocation, used for padding
    "HIGH",          // high 16 bits of a 32-bit address
    "LOW",           // low 16 bits of a 32-bit address
    "HIGHLOW",       // full 32-bit address (PE32 standard)
    "HIGHADJ",       // high 16 bits requiring adjustment
    "DIR64",         // full 64-bit address (PE32+ standard)
    "MIPS_JMPADDR",  // MIPS jump address
    "ARM_MOV32",     // ARM 32-bit move
    "THUMB_MOV32",   // Thumb 32-bit move
];

const NUM_MURMURHASH_BINS: u32 = 16;

/// Extract block-level statistics from the relocation table
/// Corresponds to Python's extract_relocation_table_info
fn extract_relocation_table_info(relocations: &[argus_parser::RelocationInfo]) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(8); 

    let num_blocks = relocations.len();
    let mut block_sizes = Vec::with_capacity(num_blocks);
    let mut entries_per_block = Vec::with_capacity(num_blocks);
    let mut total_entries = 0;
    let mut total_block_size = 0.0;

    for block in relocations {
        if let Some(block_size) = block.block_size {
            let size = block_size as f64;
            block_sizes.push(size);
            total_block_size = math::add_f64(total_block_size, size);
        }

        let entry_count = block.entries.len();
        entries_per_block.push(entry_count as f64);
        total_entries += entry_count;
    }

    // Output features in alphabetical order to match Python CSV
    
    // 1. avg_block_size
    let avg_block_size = if !block_sizes.is_empty() {
        stats::avg_f64(&block_sizes)
    } else {
        0.0
    };
    features.push("relocations.relocation_table_info.avg_block_size", avg_block_size);

    // 2. avg_entries_per_block
    let avg_entries_per_block = if num_blocks > 0 {
        stats::avg_f64(&entries_per_block)
    } else {
        0.0
    };
    features.push("relocations.relocation_table_info.avg_entries_per_block", avg_entries_per_block);

    // 3. max_block_size
    let max_block_size = if !block_sizes.is_empty() {
        block_sizes.iter().copied().fold(f64::NEG_INFINITY, f64::max)
    } else {
        0.0
    };
    features.push("relocations.relocation_table_info.max_block_size", max_block_size);

    // 4. max_entries_per_block
    let max_entries_per_block = if num_blocks > 0 {
        entries_per_block.iter().copied().fold(f64::NEG_INFINITY, f64::max)
    } else {
        0.0
    };
    features.push("relocations.relocation_table_info.max_entries_per_block", max_entries_per_block);

    // 5. num_blocks
    features.push("relocations.relocation_table_info.num_blocks", num_blocks as f64);

    // 6. total_block_size
    features.push("relocations.relocation_table_info.total_block_size", total_block_size);

    // 7. total_entries
    features.push("relocations.relocation_table_info.total_entries", total_entries as f64);
    
    // 8. total_entries_log
    let total_entries_log = math::log_i64((total_entries + 1) as i64, 10.0);
    features.push("relocations.relocation_table_info.total_entries_log", total_entries_log);

    features
}

/// Extract entry-level type analysis across all relocation entries
/// Corresponds to Python's extract_relocation_entry_info
fn extract_relocation_entry_info(relocations: &[argus_parser::RelocationInfo]) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(10);

    let mut type_counts: HashMap<&str, i32> = HashMap::new();
    let mut abs_count = 0;
    let mut known_count = 0;
    let mut unknown_types = Vec::new();
    let mut total = 0;

    for block in relocations {
        for entry in &block.entries {
            total += 1;
            
            if let Some(rtype) = entry.reloc_type {
                let rtype_str = rtype.trim();
                if !rtype_str.is_empty() {
                    *type_counts.entry(rtype_str).or_insert(0) += 1;
                    
                    if KNOWN_RELOCATION_TYPES.contains(&rtype_str) {
                        known_count += 1;
                        if rtype_str == "ABS" {
                            abs_count += 1;
                        }
                    } else {
                        unknown_types.push(rtype_str);
                    }
                }
            }
        }
    }

    // Output features in alphabetical order to match Python CSV
    
    // 1. abs_entry_count
    features.push("relocations.relocation_entry_info.abs_entry_count", abs_count as f64);
    
    // 2. abs_entry_ratio
    let abs_entry_ratio = math::div_f64(abs_count as f64, total as f64);
    features.push("relocations.relocation_entry_info.abs_entry_ratio", abs_entry_ratio);

    // 3. dir64_count
    let dir64_count = *type_counts.get("DIR64").unwrap_or(&0);
    features.push("relocations.relocation_entry_info.dir64_count", dir64_count as f64);

    // 4. highlow_count
    let highlow_count = *type_counts.get("HIGHLOW").unwrap_or(&0);
    features.push("relocations.relocation_entry_info.highlow_count", highlow_count as f64);

    // 5. known_type_count
    features.push("relocations.relocation_entry_info.known_type_count", known_count as f64);

    // 6. unique_type_count
    features.push("relocations.relocation_entry_info.unique_type_count", type_counts.len() as f64);

    // 7-10. unknown_type_bins_* and unknown_type_count
    if !unknown_types.is_empty() {
        // Python: [encoding.murmurhash(t, NUM_MURMURHASH_BINS) for t in unknown_types]
        let unknown_bins: Vec<i64> = unknown_types.iter()
            .map(|t| encoding::murmurhash_str(t, NUM_MURMURHASH_BINS) as i64)
            .collect();
        
        // 7. unknown_type_bins_avg
        let avg = stats::avg_i64(&unknown_bins);
        features.push("relocations.relocation_entry_info.unknown_type_bins_avg", avg);
        
        // 8. unknown_type_bins_max
        let max_bin = *unknown_bins.iter().max().unwrap_or(&0);
        features.push("relocations.relocation_entry_info.unknown_type_bins_max", max_bin as f64);
        
        // 9. unknown_type_bins_mode
        let mode_val = stats::mode(&unknown_bins).unwrap_or(0);
        features.push("relocations.relocation_entry_info.unknown_type_bins_mode", mode_val as f64);
    } else {
        features.push("relocations.relocation_entry_info.unknown_type_bins_avg", 0.0);
        features.push("relocations.relocation_entry_info.unknown_type_bins_max", 0.0);
        features.push("relocations.relocation_entry_info.unknown_type_bins_mode", 0.0);
    }

    // 10. unknown_type_count
    features.push("relocations.relocation_entry_info.unknown_type_count", unknown_types.len() as f64);

    features
}

/// Extract relocation features from PE data
/// Main entry point - combines both table and entry info
pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(18);
    let relocations = &pe_data.relocations;

    // Extract entry-level features first (alphabetically: entry_info before table_info)
    features.extend(extract_relocation_entry_info(relocations));

    // Extract table-level features second
    features.extend(extract_relocation_table_info(relocations));

    features
}
