//! Export table feature extraction for PE files
//!
//! Extracts features from PE export table.
//! Exports are functions/data that a DLL provides to other modules.
//! Most .exe files don't export, while DLLs typically do.
//! Export characteristics can indicate:
//! - DLL vs EXE behavior
//! - Ordinal-only exports (obfuscation technique)
//! - Forwarded exports (API hooking potential)

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::toolkit::{encoding, stats, math};
use std::collections::HashSet;

const NUM_MURMURHASH_BINS: u32 = 16;

/// Extract export table features from PE data
///
/// Produces 29 features matching the Python exports.py output, in alphabetical order:
///
/// exports.export_entry_info  (14 features, alphabetical):
///   extern_count, extern_ratio, forward_count, forward_ratio, has_forwarded_exports,
///   name_bins_avg, name_bins_max, name_bins_mode, named_count, num_entries,
///   unique_forward_libraries, unique_name_count, unnamed_count, unnamed_ratio
///
/// exports.export_table_info  (15 features, alphabetical):
///   export_addr_table_cnt, export_flags_nonzero, major_version, minor_version,
///   module_name_bin, module_name_has_dll_extension, module_name_length, module_name_unusual_length,
///   names_addr_table_cnt, ordinal_base, ordinal_base_nonstandard,
///   timestamp_is_zero, timestamp_log, unnamed_export_count, unnamed_export_ratio
pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(29);
    let exports = &pe_data.exports;

    // -------------------------------------------------------------------------
    // Entry-level features  (mirrors extract_export_entry_info in exports.py)
    // Emitted in alphabetical order by feature name.
    // -------------------------------------------------------------------------

    let entries = &exports.entries;
    let num_entries = entries.len();

    let mut named_count: usize = 0;
    let mut extern_count: usize = 0;
    let mut forward_count: usize = 0;
    let mut unique_names: HashSet<&str> = HashSet::with_capacity(num_entries);
    let mut unique_forward_libs: HashSet<String> = HashSet::with_capacity(num_entries);
    let mut name_bins: Vec<i64> = Vec::with_capacity(num_entries);

    for entry in entries {
        if let Some(name) = &entry.name {
            named_count += 1;
            unique_names.insert(name.as_str());
            name_bins.push(encoding::murmurhash_str(name, NUM_MURMURHASH_BINS) as i64);
        }
        if entry.is_extern.unwrap_or(false) {
            extern_count += 1;
        }
        if let Some(fwd) = &entry.forward_information {
            forward_count += 1;
            if let Some(lib) = &fwd.library {
                unique_forward_libs.insert(lib.trim().to_lowercase());
            }
        }
    }

    let unnamed_count = num_entries - named_count;
    let unique_name_count = unique_names.len();
    let unique_forward_libraries = unique_forward_libs.len();

    let (name_bins_mode, name_bins_avg, name_bins_max) = if !name_bins.is_empty() {
        (
            stats::mode(&name_bins).unwrap_or(0) as f64,
            stats::avg_i64(&name_bins),
            *name_bins.iter().max().unwrap_or(&0) as f64,
        )
    } else {
        (0.0, 0.0, 0.0)
    };

    // Alphabetical order within exports.export_entry_info.*
    features.push("exports.export_entry_info.extern_count", extern_count as f64);
    features.push("exports.export_entry_info.extern_ratio", if num_entries > 0 { math::div_f64(extern_count as f64, num_entries as f64) } else { 0.0 });
    features.push("exports.export_entry_info.forward_count", forward_count as f64);
    features.push("exports.export_entry_info.forward_ratio", if num_entries > 0 { math::div_f64(forward_count as f64, num_entries as f64) } else { 0.0 });
    features.push("exports.export_entry_info.has_forwarded_exports", if forward_count > 0 { 1.0 } else { 0.0 });
    features.push("exports.export_entry_info.name_bins_avg", name_bins_avg);
    features.push("exports.export_entry_info.name_bins_max", name_bins_max);
    features.push("exports.export_entry_info.name_bins_mode", name_bins_mode);
    features.push("exports.export_entry_info.named_count", named_count as f64);
    features.push("exports.export_entry_info.num_entries", num_entries as f64);
    features.push("exports.export_entry_info.unique_forward_libraries", unique_forward_libraries as f64);
    features.push("exports.export_entry_info.unique_name_count", unique_name_count as f64);
    features.push("exports.export_entry_info.unnamed_count", unnamed_count as f64);
    features.push("exports.export_entry_info.unnamed_ratio", if num_entries > 0 { math::div_f64(unnamed_count as f64, num_entries as f64) } else { 0.0 });

    // -------------------------------------------------------------------------
    // Table-level features  (mirrors extract_export_table_info in exports.py)
    // Emitted in alphabetical order by feature name.
    // -------------------------------------------------------------------------

    let addr_cnt = exports.export_addr_table_cnt.unwrap_or(0);
    let names_cnt = exports.names_addr_table_cnt.unwrap_or(0);
    let unnamed_export_count = addr_cnt.saturating_sub(names_cnt);
    let flags = exports.export_flags.unwrap_or(0);
    let ts = exports.timestamp.unwrap_or(0);
    let ordinal_base = exports.ordinal_base.unwrap_or(0);

    // DLL/module name analysis
    let (module_name_bin, module_name_length, module_name_has_dll_extension, module_name_unusual_length) = 
        if let Some(ref name) = exports.name {
            let module_name = name.trim();
            if !module_name.is_empty() {
                let name_lower = module_name.to_lowercase();
                let bin = encoding::murmurhash_str(&name_lower, NUM_MURMURHASH_BINS);
                let length = module_name.len();
                let has_dll_ext = name_lower.ends_with(".dll");
                let unusual_length = length < 5 || length > 64;
                (bin, length, has_dll_ext, unusual_length)
            } else {
                (0, 0, false, false)
            }
        } else {
            (0, 0, false, false)
        };

    // Alphabetical order within exports.export_table_info.*
    features.push("exports.export_table_info.export_addr_table_cnt", addr_cnt as f64);
    features.push("exports.export_table_info.export_flags_nonzero", if flags != 0 { 1.0 } else { 0.0 });
    features.push("exports.export_table_info.major_version", exports.major_version.unwrap_or(0) as f64);
    features.push("exports.export_table_info.minor_version", exports.minor_version.unwrap_or(0) as f64);
    features.push("exports.export_table_info.module_name_bin", module_name_bin as f64);
    features.push("exports.export_table_info.module_name_has_dll_extension", if module_name_has_dll_extension { 1.0 } else { 0.0 });
    features.push("exports.export_table_info.module_name_length", module_name_length as f64);
    features.push("exports.export_table_info.module_name_unusual_length", if module_name_unusual_length { 1.0 } else { 0.0 });
    features.push("exports.export_table_info.names_addr_table_cnt", names_cnt as f64);
    features.push("exports.export_table_info.ordinal_base", ordinal_base as f64);
    // Only flag nonstandard ordinal_base if there are actual exports
    features.push("exports.export_table_info.ordinal_base_nonstandard", if ordinal_base != 1 && addr_cnt > 0 { 1.0 } else { 0.0 });
    features.push("exports.export_table_info.timestamp_is_zero", if ts == 0 { 1.0 } else { 0.0 });
    features.push("exports.export_table_info.timestamp_log", if ts > 0 { math::log_f64(ts as f64, 10.0) } else { 0.0 });
    features.push("exports.export_table_info.unnamed_export_count", unnamed_export_count as f64);
    features.push("exports.export_table_info.unnamed_export_ratio", if addr_cnt > 0 { math::div_f64(unnamed_export_count as f64, addr_cnt as f64) } else { 0.0 });

    features
}
