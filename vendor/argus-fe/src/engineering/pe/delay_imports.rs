//! Delay imports feature extraction for PE files
//! Extracts features from PE delay-loaded imports.

use crate::extractor::FeatureVector;
use argus_parser::{PEData, DelayImportInfo};
use argus_parser::toolkit::{encoding, math, stats};
use std::collections::HashSet;

// Standard Windows system DLLs
const KNOWN_SYSTEM_DLLS: &[&str] = &[
    // core OS
    "kernel32.dll", "kernelbase.dll", "ntdll.dll",
    // user interface
    "user32.dll", "gdi32.dll", "comctl32.dll", "comdlg32.dll",
    // security & crypto
    "advapi32.dll", "crypt32.dll", "bcrypt.dll", "ncrypt.dll",
    "wintrust.dll", "secur32.dll",
    // runtime
    "msvcrt.dll", "ucrtbase.dll", "vcruntime140.dll", "msvcp140.dll",
    // shell
    "shell32.dll", "shlwapi.dll", "ole32.dll", "oleaut32.dll",
    // networking
    "ws2_32.dll", "wsock32.dll", "wininet.dll", "winhttp.dll",
    "urlmon.dll", "iphlpapi.dll", "dnsapi.dll",
    // system services
    "rpcrt4.dll", "setupapi.dll", "version.dll", "psapi.dll",
    "dbghelp.dll", "netapi32.dll", "wtsapi32.dll", "cabinet.dll",
    "mpr.dll",
];

// Subsets for aggregate counts
const NETWORK_DLLS: &[&str] = &["ws2_32.dll", "wininet.dll", "winhttp.dll", "urlmon.dll"];
const CRYPTO_DLLS: &[&str] = &["crypt32.dll", "bcrypt.dll"];

const NUM_MURMURHASH_BINS: u32 = 16;

/// Extract delay import features from PE data
pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(27);
    
    extract_delay_import_entry_info(&pe_data.delay_imports, &mut features);
    extract_delay_import_table_info(&pe_data.delay_imports, &mut features);
    
    features
}

/// Extract DLL-level counts, name analysis, and presence flags for delay-loaded imports
fn extract_delay_import_table_info(delay_imports: &[DelayImportInfo], features: &mut FeatureVector) {
    let num_libs = delay_imports.len();
    
    // Collect import counts and DLL names in single pass
    let mut import_counts = Vec::with_capacity(num_libs);
    let mut dll_names = Vec::with_capacity(num_libs);
    let mut known_count = 0;
    let mut unknown_names = Vec::new();
    let mut has_bound = false;
    let mut attribute_nonzero_count = 0;
    let mut has_unload_info = false;
    
    for imp in delay_imports {
        let entry_count = imp.entries.len();
        import_counts.push(entry_count);
        
        if let Some(name) = &imp.name {
            let name_lower = name.trim().to_lowercase();
            if !name_lower.is_empty() {
                dll_names.push(name_lower.clone());
                
                if KNOWN_SYSTEM_DLLS.contains(&name_lower.as_str()) {
                    known_count += 1;
                } else {
                    unknown_names.push(name_lower);
                }
            }
        }
        
        if !has_bound && imp.timestamp.unwrap_or(0) != 0 {
            has_bound = true;
        }
        
        if imp.attribute.unwrap_or(0) != 0 {
            attribute_nonzero_count += 1;
        }
        
        if !has_unload_info && imp.unload_info_table.unwrap_or(0) != 0 {
            has_unload_info = true;
        }
    }
    
    let import_counts_i64: Vec<i64> = import_counts.iter().map(|&c| c as i64).collect();
    let total_imports: i64 = import_counts_i64.iter().sum();
    let avg_imports = stats::avg_i64(&import_counts_i64);
    let max_imports = import_counts_i64.iter().max().copied().unwrap_or(0);
    // Unknown DLL murmurhash bins
    let (unknown_dll_bins_mode, unknown_dll_bins_avg, unknown_dll_bins_max) = if !unknown_names.is_empty() {
        let bins: Vec<i64> = unknown_names.iter()
            .map(|n| encoding::murmurhash_str(n, NUM_MURMURHASH_BINS) as i64)
            .collect();
        let mode = stats::mode(&bins).unwrap_or(0);
        let avg = stats::avg_i64(&bins);
        let max = bins.iter().max().copied().unwrap_or(0);
        (mode, avg, max)
    } else {
        (0, 0.0, 0)
    };
    
    // Convert to HashSet for O(1) lookup
    let dll_set: HashSet<&str> = dll_names.iter().map(|s| s.as_str()).collect();
    
    // Count network and crypto DLLs
    let network_dll_count = NETWORK_DLLS.iter().filter(|&&d| dll_set.contains(d)).count();
    let crypto_dll_count = CRYPTO_DLLS.iter().filter(|&&d| dll_set.contains(d)).count();
    
    // Add features in ALPHABETICAL order
    features.push("delay_imports.delay_import_table_info.attribute_nonzero_count", attribute_nonzero_count as f64);
    features.push("delay_imports.delay_import_table_info.avg_imports_per_library", avg_imports);
    features.push("delay_imports.delay_import_table_info.crypto_dll_count", crypto_dll_count as f64);
    
    // has_{notable_dll} features in alphabetical order
    features.push("delay_imports.delay_import_table_info.has_bcrypt_dll", if dll_set.contains("bcrypt.dll") { 1.0 } else { 0.0 });
    features.push("delay_imports.delay_import_table_info.has_bound_delay_imports", if has_bound { 1.0 } else { 0.0 });
    features.push("delay_imports.delay_import_table_info.has_cabinet_dll", if dll_set.contains("cabinet.dll") { 1.0 } else { 0.0 });
    features.push("delay_imports.delay_import_table_info.has_crypt32_dll", if dll_set.contains("crypt32.dll") { 1.0 } else { 0.0 });
    features.push("delay_imports.delay_import_table_info.has_dbghelp_dll", if dll_set.contains("dbghelp.dll") { 1.0 } else { 0.0 });
    features.push("delay_imports.delay_import_table_info.has_ntdll_dll", if dll_set.contains("ntdll.dll") { 1.0 } else { 0.0 });
    features.push("delay_imports.delay_import_table_info.has_unload_info", if has_unload_info { 1.0 } else { 0.0 });
    features.push("delay_imports.delay_import_table_info.has_urlmon_dll", if dll_set.contains("urlmon.dll") { 1.0 } else { 0.0 });
    features.push("delay_imports.delay_import_table_info.has_winhttp_dll", if dll_set.contains("winhttp.dll") { 1.0 } else { 0.0 });
    features.push("delay_imports.delay_import_table_info.has_wininet_dll", if dll_set.contains("wininet.dll") { 1.0 } else { 0.0 });
    features.push("delay_imports.delay_import_table_info.has_ws2_32_dll", if dll_set.contains("ws2_32.dll") { 1.0 } else { 0.0 });
    
    features.push("delay_imports.delay_import_table_info.known_dll_count", known_count as f64);
    features.push("delay_imports.delay_import_table_info.max_imports_per_library", max_imports as f64);
    features.push("delay_imports.delay_import_table_info.network_dll_count", network_dll_count as f64);
    features.push("delay_imports.delay_import_table_info.num_libraries", num_libs as f64);
    features.push("delay_imports.delay_import_table_info.total_imports", total_imports as f64);
    features.push("delay_imports.delay_import_table_info.unknown_dll_bins_avg", unknown_dll_bins_avg);
    features.push("delay_imports.delay_import_table_info.unknown_dll_bins_max", unknown_dll_bins_max as f64);
    features.push("delay_imports.delay_import_table_info.unknown_dll_bins_mode", unknown_dll_bins_mode as f64);
    features.push("delay_imports.delay_import_table_info.unknown_dll_count", unknown_names.len() as f64);
}

/// Extract function-level aggregates across all delay import entries
fn extract_delay_import_entry_info(delay_imports: &[DelayImportInfo], features: &mut FeatureVector) {
    let mut ordinal_count = 0;
    let mut named_count = 0;
    let mut all_names = Vec::new();
    
    for imp in delay_imports {
        for entry in &imp.entries {
            if entry.is_ordinal.unwrap_or(false) {
                ordinal_count += 1;
            } else {
                named_count += 1;
            }
            
            if let Some(name) = &entry.name {
                if !name.is_empty() {
                    all_names.push(name.clone());
                }
            }
        }
    }
    
    let total = ordinal_count + named_count;
    let ordinal_ratio = math::div_f64(ordinal_count as f64, total as f64);
    
    // Count unique function names using HashSet
    let unique_count = all_names.iter().collect::<HashSet<_>>().len();
    
    // Add features in ALPHABETICAL order
    features.push("delay_imports.delay_import_entry_info.named_import_count", named_count as f64);
    features.push("delay_imports.delay_import_entry_info.ordinal_import_count", ordinal_count as f64);
    features.push("delay_imports.delay_import_entry_info.ordinal_import_ratio", ordinal_ratio);
    features.push("delay_imports.delay_import_entry_info.unique_function_count", unique_count as f64);
}
