//! PE Data Directory feature extraction
//!
//! Replicates the Python implementation exactly.
//! Extracts features from the PE data directory table (IMAGE_DATA_DIRECTORY array).

use crate::extractor::FeatureVector;
use argus_parser::{PEData, DataDirectoryInfo};
use argus_parser::toolkit::stats;

const KNOWN_DATA_DIRECTORY_TYPES: &[&str] = &[
    "EXPORT_TABLE",
    "IMPORT_TABLE",
    "RESOURCE_TABLE",
    "EXCEPTION_TABLE",
    "CERTIFICATE_TABLE",
    "BASE_RELOCATION_TABLE",
    "DEBUG",
    "ARCHITECTURE",
    "GLOBAL_PTR",
    "TLS_TABLE",
    "LOAD_CONFIG_TABLE",
    "BOUND_IMPORT",
    "IAT",
    "DELAY_IMPORT_DESCRIPTOR",
    "CLR_RUNTIME_HEADER",
    "RESERVED",
];

const EXPECTED_DIRECTORIES: &[&str] = &[
    "IMPORT_TABLE",
    "IAT",
];

/// Check if a data directory entry is non-empty (has both RVA and size)
fn is_present(entry: &DataDirectoryInfo) -> bool {
    entry.rva.unwrap_or(0) != 0 && entry.size.unwrap_or(0) != 0
}

/// Extract data directory features from PE data
pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(31);
    extract_data_directory_info(pe_data, &mut features);
    features
}

/// Extract aggregate features from the data directory table
fn extract_data_directory_info(pe_data: &PEData, features: &mut FeatureVector) {
    let data_dirs = &pe_data.data_directories;
    let total_entries = data_dirs.len();

    // Single pass: build dir_map, collect sizes, count unknowns
    let mut dir_map = std::collections::HashMap::with_capacity(total_entries);
    let mut sizes = Vec::with_capacity(total_entries);
    let mut unknown_count = 0;

    for entry in data_dirs {
        if let Some(type_name) = entry.r#type {
            dir_map.insert(type_name, entry);
            
            if is_present(entry) {
                sizes.push(entry.size.unwrap_or(0) as i64);
                
                // Count unknown types in same pass
                if !KNOWN_DATA_DIRECTORY_TYPES.contains(&type_name) {
                    unknown_count += 1;
                }
            }
        }
    }

    // Count present directories
    let present_count = dir_map.values().filter(|e| is_present(e)).count();
    let empty_count = total_entries - present_count;

    // Size statistics
    let total_size: i64 = sizes.iter().sum();
    let avg_size = if !sizes.is_empty() {
        stats::avg_i64(&sizes)
    } else {
        0.0
    };
    let max_size = sizes.iter().max().copied().unwrap_or(0);

    // Anomaly detection
    let missing_expected = EXPECTED_DIRECTORIES.iter()
        .filter(|&&dir_type| !dir_map.get(dir_type).map_or(false, |e| is_present(e)))
        .count();

    let no_imports = if dir_map.get("IMPORT_TABLE").map_or(false, |e| is_present(e)) { 0.0 } else { 1.0 };

    // Extract all has_{dir_type} values
    let has_base_relocation_table = if dir_map.get("BASE_RELOCATION_TABLE").map_or(false, |e| is_present(e)) { 1.0 } else { 0.0 };
    let has_certificate_table = if dir_map.get("CERTIFICATE_TABLE").map_or(false, |e| is_present(e)) { 1.0 } else { 0.0 };
    let has_clr_runtime_header = if dir_map.get("CLR_RUNTIME_HEADER").map_or(false, |e| is_present(e)) { 1.0 } else { 0.0 };
    let has_debug = if dir_map.get("DEBUG").map_or(false, |e| is_present(e)) { 1.0 } else { 0.0 };
    let has_delay_import_descriptor = if dir_map.get("DELAY_IMPORT_DESCRIPTOR").map_or(false, |e| is_present(e)) { 1.0 } else { 0.0 };
    let has_exception_table = if dir_map.get("EXCEPTION_TABLE").map_or(false, |e| is_present(e)) { 1.0 } else { 0.0 };
    let has_export_table = if dir_map.get("EXPORT_TABLE").map_or(false, |e| is_present(e)) { 1.0 } else { 0.0 };
    let has_import_table = if dir_map.get("IMPORT_TABLE").map_or(false, |e| is_present(e)) { 1.0 } else { 0.0 };
    let has_load_config_table = if dir_map.get("LOAD_CONFIG_TABLE").map_or(false, |e| is_present(e)) { 1.0 } else { 0.0 };
    let has_resource_table = if dir_map.get("RESOURCE_TABLE").map_or(false, |e| is_present(e)) { 1.0 } else { 0.0 };
    let has_tls_table = if dir_map.get("TLS_TABLE").map_or(false, |e| is_present(e)) { 1.0 } else { 0.0 };

    // Extract all size_{dir_type} values
    let size_base_relocation_table = dir_map.get("BASE_RELOCATION_TABLE")
        .filter(|e| is_present(e)).and_then(|e| e.size).unwrap_or(0) as f64;
    let size_certificate_table = dir_map.get("CERTIFICATE_TABLE")
        .filter(|e| is_present(e)).and_then(|e| e.size).unwrap_or(0) as f64;
    let size_clr_runtime_header = dir_map.get("CLR_RUNTIME_HEADER")
        .filter(|e| is_present(e)).and_then(|e| e.size).unwrap_or(0) as f64;
    let size_debug = dir_map.get("DEBUG")
        .filter(|e| is_present(e)).and_then(|e| e.size).unwrap_or(0) as f64;
    let size_delay_import_descriptor = dir_map.get("DELAY_IMPORT_DESCRIPTOR")
        .filter(|e| is_present(e)).and_then(|e| e.size).unwrap_or(0) as f64;
    let size_exception_table = dir_map.get("EXCEPTION_TABLE")
        .filter(|e| is_present(e)).and_then(|e| e.size).unwrap_or(0) as f64;
    let size_export_table = dir_map.get("EXPORT_TABLE")
        .filter(|e| is_present(e)).and_then(|e| e.size).unwrap_or(0) as f64;
    let size_import_table = dir_map.get("IMPORT_TABLE")
        .filter(|e| is_present(e)).and_then(|e| e.size).unwrap_or(0) as f64;
    let size_load_config_table = dir_map.get("LOAD_CONFIG_TABLE")
        .filter(|e| is_present(e)).and_then(|e| e.size).unwrap_or(0) as f64;
    let size_resource_table = dir_map.get("RESOURCE_TABLE")
        .filter(|e| is_present(e)).and_then(|e| e.size).unwrap_or(0) as f64;
    let size_tls_table = dir_map.get("TLS_TABLE")
        .filter(|e| is_present(e)).and_then(|e| e.size).unwrap_or(0) as f64;

    // Add features in ALPHABETICAL order to match Python's sorted output
    features.push("data_directory.data_directory_info.avg_size", avg_size);
    features.push("data_directory.data_directory_info.empty_count", empty_count as f64);
    features.push("data_directory.data_directory_info.has_base_relocation_table", has_base_relocation_table);
    features.push("data_directory.data_directory_info.has_certificate_table", has_certificate_table);
    features.push("data_directory.data_directory_info.has_clr_runtime_header", has_clr_runtime_header);
    features.push("data_directory.data_directory_info.has_debug", has_debug);
    features.push("data_directory.data_directory_info.has_delay_import_descriptor", has_delay_import_descriptor);
    features.push("data_directory.data_directory_info.has_exception_table", has_exception_table);
    features.push("data_directory.data_directory_info.has_export_table", has_export_table);
    features.push("data_directory.data_directory_info.has_import_table", has_import_table);
    features.push("data_directory.data_directory_info.has_load_config_table", has_load_config_table);
    features.push("data_directory.data_directory_info.has_resource_table", has_resource_table);
    features.push("data_directory.data_directory_info.has_tls_table", has_tls_table);
    features.push("data_directory.data_directory_info.max_size", max_size as f64);
    features.push("data_directory.data_directory_info.missing_expected_count", missing_expected as f64);
    features.push("data_directory.data_directory_info.no_imports", no_imports);
    features.push("data_directory.data_directory_info.present_count", present_count as f64);
    features.push("data_directory.data_directory_info.size_base_relocation_table", size_base_relocation_table);
    features.push("data_directory.data_directory_info.size_certificate_table", size_certificate_table);
    features.push("data_directory.data_directory_info.size_clr_runtime_header", size_clr_runtime_header);
    features.push("data_directory.data_directory_info.size_debug", size_debug);
    features.push("data_directory.data_directory_info.size_delay_import_descriptor", size_delay_import_descriptor);
    features.push("data_directory.data_directory_info.size_exception_table", size_exception_table);
    features.push("data_directory.data_directory_info.size_export_table", size_export_table);
    features.push("data_directory.data_directory_info.size_import_table", size_import_table);
    features.push("data_directory.data_directory_info.size_load_config_table", size_load_config_table);
    features.push("data_directory.data_directory_info.size_resource_table", size_resource_table);
    features.push("data_directory.data_directory_info.size_tls_table", size_tls_table);

    features.push("data_directory.data_directory_info.total_entries", total_entries as f64);
    features.push("data_directory.data_directory_info.total_size", total_size as f64);
    features.push("data_directory.data_directory_info.unknown_type_count", unknown_count as f64);
}
