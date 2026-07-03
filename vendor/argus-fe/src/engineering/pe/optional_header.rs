//! PE Optional Header feature extraction
//!
//! Replicates the Python implementation exactly.
//! Extracts features from the PE Optional Header (IMAGE_OPTIONAL_HEADER).

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::toolkit::{encoding, stats, math};
use std::collections::HashSet;

// Known DLL characteristics flags
const KNOWN_DLL_CHARACTERISTICS: &[&str] = &[
    "HIGH_ENTROPY_VA",
    "DYNAMIC_BASE",
    "FORCE_INTEGRITY",
    "NX_COMPAT",
    "NO_ISOLATION",
    "NO_SEH",
    "NO_BIND",
    "APPCONTAINER",
    "WDM_DRIVER",
    "GUARD_CF",
    "TERMINAL_SERVER_AWARE",
];

const NUM_MURMURHASH_BINS: u32 = 16;

// Security flags expected in modern PE files — absence is suspicious
const EXPECTED_DLL_CHARACTERISTICS: &[&str] = &[
    "DYNAMIC_BASE",
    "NX_COMPAT",
];

// Flags that should NOT be present in normal user-mode apps
const UNEXPECTED_DLL_CHARACTERISTICS: &[&str] = &[
    "NO_SEH",
    "NO_ISOLATION",
    "NO_BIND",
    "WDM_DRIVER",
];

// Known subsystem values
const KNOWN_SUBSYSTEMS: &[&str] = &[
    "UNKNOWN", "NATIVE", "WINDOWS_GUI", "WINDOWS_CUI",
    "OS2_CUI", "POSIX_CUI", "WINDOWS_CE_GUI",
    "EFI_APPLICATION", "EFI_BOOT_SERVICE_DRIVER",
    "EFI_RUNTIME_DRIVER", "EFI_ROM", "XBOX",
    "WINDOWS_BOOT_APPLICATION",
];


/// Extract optional header features from PE data
/// Replicates Python extract_optional_header_info() exactly
pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(49);
    
    // Extract in same order as Python: dll_characteristics_list_info FIRST, then optional_header_info
    extract_dll_characteristics_list_info(pe_data, &mut features);
    extract_optional_header_info(pe_data, &mut features);
    
    features
}

/// Extract engineered features from the PE optional header
/// Direct translation of Python extract_optional_header_info()
/// Features are added in ALPHABETICAL order to match Python's sorted dict behavior
fn extract_optional_header_info(pe_data: &PEData, features: &mut FeatureVector) {
    let oh = &pe_data.optional_header;

    // Calculate all values first
    let major_linker = oh.major_linker_version.unwrap_or(0);
    let minor_linker = oh.minor_linker_version.unwrap_or(0);
    let sizeof_code = oh.sizeof_code.unwrap_or(0);
    let sizeof_initialized_data = oh.sizeof_initialized_data.unwrap_or(0);
    let sizeof_uninitialized_data = oh.sizeof_uninitialized_data.unwrap_or(0);
    let total_data = sizeof_code + sizeof_initialized_data + sizeof_uninitialized_data;
    let code_to_total_ratio = math::div_f64(sizeof_code as f64, total_data as f64);
    let baseof_code = oh.baseof_code.unwrap_or(0);
    let entrypoint = oh.addressof_entrypoint.unwrap_or(0);
    let entrypoint_below_code_base = if entrypoint > 0 && baseof_code > 0 && entrypoint < baseof_code { 1.0 } else { 0.0 };
    let imagebase = oh.imagebase.unwrap_or(0);
    let imagebase_nonstandard = if imagebase != 0x400000 && imagebase != 0x10000000 && imagebase != 0x140000000 { 1.0 } else { 0.0 };
    let section_alignment = oh.section_alignment.unwrap_or(0);
    let file_alignment = oh.file_alignment.unwrap_or(0);
    let alignment_nonstandard = if (section_alignment != 0x1000 && section_alignment != 0x200) || (file_alignment != 0x200 && file_alignment != 0x1000) { 1.0 } else { 0.0 };
    let major_os = oh.major_operating_system_version.unwrap_or(0);
    let minor_os = oh.minor_operating_system_version.unwrap_or(0);
    let major_image = oh.major_image_version.unwrap_or(0);
    let minor_image = oh.minor_image_version.unwrap_or(0);
    let major_subsystem = oh.major_subsystem_version.unwrap_or(0);
    let minor_subsystem = oh.minor_subsystem_version.unwrap_or(0);
    let win32_version_value = oh.win32_version_value.unwrap_or(0);
    let win32_version_nonzero = if win32_version_value != 0 { 1.0 } else { 0.0 };
    let sizeof_image = oh.sizeof_image.unwrap_or(0);
    let sizeof_headers = oh.sizeof_headers.unwrap_or(0);
    let headers_to_image_ratio = math::div_f64(sizeof_headers as f64, sizeof_image as f64);
    let checksum = oh.checksum.unwrap_or(0);
    let checksum_nonzero = if checksum != 0 { 1.0 } else { 0.0 };
    
    // Store uppercase subsystem ONCE, avoid repeated to_uppercase() calls
    // Check subsystem flags without allocating - compare bytes directly
    let subsystem_bytes = oh.subsystem.as_bytes();
    let is_windows_gui = subsystem_bytes.eq_ignore_ascii_case(b"WINDOWS_GUI");
    let is_windows_cui = subsystem_bytes.eq_ignore_ascii_case(b"WINDOWS_CUI");
    let is_native = subsystem_bytes.eq_ignore_ascii_case(b"NATIVE");
    
    // Only allocate String if we need to check against KNOWN_SUBSYSTEMS
    let subsystem_known = KNOWN_SUBSYSTEMS.iter().any(|&known| {
        subsystem_bytes.eq_ignore_ascii_case(known.as_bytes())
    });
    
    let stack_reserve = oh.sizeof_stack_reserve.unwrap_or(0);
    let stack_commit = oh.sizeof_stack_commit.unwrap_or(0);
    let stack_reserve_log = math::log_i64((stack_reserve + 1) as i64, 10.0);
    let stack_commit_log = math::log_i64((stack_commit + 1) as i64, 10.0);
    let stack_commit_reserve_ratio = math::div_f64(stack_commit as f64, stack_reserve as f64);
    
    let heap_reserve = oh.sizeof_heap_reserve.unwrap_or(0);
    let heap_commit = oh.sizeof_heap_commit.unwrap_or(0);
    let heap_reserve_log = math::log_i64((heap_reserve + 1) as i64, 10.0);
    let heap_commit_log = math::log_i64((heap_commit + 1) as i64, 10.0);
    let heap_commit_reserve_ratio = math::div_f64(heap_commit as f64, heap_reserve as f64);
    let loader_flags = oh.loader_flags.unwrap_or(0);
    let loader_flags_nonzero = if loader_flags != 0 { 1.0 } else { 0.0 };
    let numberof_rva_and_size = oh.numberof_rva_and_size.unwrap_or(0);
    let rva_and_size_nonstandard = if numberof_rva_and_size != 16 { 1.0 } else { 0.0 };

    features.push("optional_header.optional_header_info.alignment_nonstandard", alignment_nonstandard);
    features.push("optional_header.optional_header_info.checksum_nonzero", checksum_nonzero);
    features.push("optional_header.optional_header_info.code_to_total_ratio", code_to_total_ratio);
    features.push("optional_header.optional_header_info.entrypoint_below_code_base", entrypoint_below_code_base);
    features.push("optional_header.optional_header_info.file_alignment", file_alignment as f64);
    features.push("optional_header.optional_header_info.headers_to_image_ratio", headers_to_image_ratio);
    features.push("optional_header.optional_header_info.heap_commit_reserve_ratio", heap_commit_reserve_ratio);
    features.push("optional_header.optional_header_info.imagebase", imagebase as f64);
    features.push("optional_header.optional_header_info.imagebase_nonstandard", imagebase_nonstandard);
    features.push("optional_header.optional_header_info.loader_flags_nonzero", loader_flags_nonzero);
    features.push("optional_header.optional_header_info.major_image_version", major_image as f64);
    features.push("optional_header.optional_header_info.major_linker_version", major_linker as f64);
    features.push("optional_header.optional_header_info.major_os_version", major_os as f64);
    features.push("optional_header.optional_header_info.major_subsystem_version", major_subsystem as f64);
    features.push("optional_header.optional_header_info.minor_image_version", minor_image as f64);
    features.push("optional_header.optional_header_info.minor_linker_version", minor_linker as f64);
    features.push("optional_header.optional_header_info.minor_os_version", minor_os as f64);
    features.push("optional_header.optional_header_info.minor_subsystem_version", minor_subsystem as f64);
    features.push("optional_header.optional_header_info.numberof_rva_and_size", numberof_rva_and_size as f64);
    features.push("optional_header.optional_header_info.rva_and_size_nonstandard", rva_and_size_nonstandard);
    features.push("optional_header.optional_header_info.section_alignment", section_alignment as f64);
    features.push("optional_header.optional_header_info.sizeof_code", sizeof_code as f64);
    features.push("optional_header.optional_header_info.sizeof_headers", sizeof_headers as f64);
    features.push("optional_header.optional_header_info.sizeof_heap_commit_log", heap_commit_log);
    features.push("optional_header.optional_header_info.sizeof_heap_reserve_log", heap_reserve_log);
    features.push("optional_header.optional_header_info.sizeof_image", sizeof_image as f64);
    features.push("optional_header.optional_header_info.sizeof_initialized_data", sizeof_initialized_data as f64);
    features.push("optional_header.optional_header_info.sizeof_stack_commit_log", stack_commit_log);
    features.push("optional_header.optional_header_info.sizeof_stack_reserve_log", stack_reserve_log);
    features.push("optional_header.optional_header_info.sizeof_uninitialized_data", sizeof_uninitialized_data as f64);
    features.push("optional_header.optional_header_info.stack_commit_reserve_ratio", stack_commit_reserve_ratio);
    features.push("optional_header.optional_header_info.subsystem_is_cui", if is_windows_cui { 1.0 } else { 0.0 });
    features.push("optional_header.optional_header_info.subsystem_is_gui", if is_windows_gui { 1.0 } else { 0.0 });
    features.push("optional_header.optional_header_info.subsystem_is_native", if is_native { 1.0 } else { 0.0 });
    features.push("optional_header.optional_header_info.subsystem_is_unknown", if !subsystem_known { 1.0 } else { 0.0 });
    features.push("optional_header.optional_header_info.win32_version_nonzero", win32_version_nonzero);
}

/// Extract features from the DLL characteristics flag list
/// Direct translation of Python extract_dll_characteristics_list_info()
/// Features are added in alphabetical order to match Python's sorted dict behavior
fn extract_dll_characteristics_list_info(pe_data: &PEData, features: &mut FeatureVector) {
    let oh = &pe_data.optional_header;
    let chars_list = &oh.dll_characteristics_list;

    // Pre-allocate with capacity to avoid growing
    let mut unknown_bins = Vec::with_capacity(chars_list.len());
    
    // Build char_set directly from chars_list - use it for all lookups
    // This avoids creating known_set separately (one HashSet instead of two)
    let char_set: HashSet<&str> = chars_list.iter().map(|s| &s[..]).collect();
    
    // Count known characteristics by checking against static array
    let mut known_count = 0;
    for &known in KNOWN_DLL_CHARACTERISTICS {
        if char_set.contains(known) {
            known_count += 1;
        }
    }
    
    // Count unknown characteristics and collect murmurhash bins
    for char_str in chars_list {
        let is_known = KNOWN_DLL_CHARACTERISTICS.iter().any(|&k| k == &char_str[..]);
        if !is_known {
            let bin = encoding::murmurhash_str(char_str, NUM_MURMURHASH_BINS);
            unknown_bins.push(bin as i64);
        }
    }

    // Anomaly detection: expected flags missing + unexpected flags present
    let missing_expected = EXPECTED_DLL_CHARACTERISTICS.iter()
        .filter(|&&flag| !char_set.contains(flag))
        .count();
    
    let present_unexpected = UNEXPECTED_DLL_CHARACTERISTICS.iter()
        .filter(|&&flag| char_set.contains(flag))
        .count();

    // Add features in ALPHABETICAL order to match Python's sorted output
    features.push("optional_header.dll_characteristics_list_info.anomaly_missing_expected", missing_expected as f64);
    features.push("optional_header.dll_characteristics_list_info.anomaly_present_unexpected", present_unexpected as f64);
    features.push("optional_header.dll_characteristics_list_info.count", chars_list.len() as f64);
    features.push("optional_header.dll_characteristics_list_info.has_aslr", if char_set.contains("DYNAMIC_BASE") { 1.0 } else { 0.0 });
    features.push("optional_header.dll_characteristics_list_info.has_cfg", if char_set.contains("GUARD_CF") { 1.0 } else { 0.0 });
    features.push("optional_header.dll_characteristics_list_info.has_dep", if char_set.contains("NX_COMPAT") { 1.0 } else { 0.0 });
    features.push("optional_header.dll_characteristics_list_info.has_high_entropy_va", if char_set.contains("HIGH_ENTROPY_VA") { 1.0 } else { 0.0 });
    features.push("optional_header.dll_characteristics_list_info.known_count", known_count as f64);
    features.push("optional_header.dll_characteristics_list_info.security_mitigations_count", 
        [
            char_set.contains("DYNAMIC_BASE"),
            char_set.contains("NX_COMPAT"),
            char_set.contains("GUARD_CF"),
            char_set.contains("HIGH_ENTROPY_VA"),
        ].iter().filter(|&&x| x).count() as f64
    );

    // Murmurhash bin statistics for unknown DLL characteristics
    if !unknown_bins.is_empty() {
        let avg_val = stats::avg_i64(&unknown_bins);
        let max_val = *unknown_bins.iter().max().unwrap_or(&0);
        let mode_val = stats::mode(&unknown_bins).unwrap_or(0);
        
        features.push("optional_header.dll_characteristics_list_info.unknown_bins_avg", avg_val as f64);
        features.push("optional_header.dll_characteristics_list_info.unknown_bins_max", max_val as f64);
        features.push("optional_header.dll_characteristics_list_info.unknown_bins_mode", mode_val as f64);
    } else {
        features.push("optional_header.dll_characteristics_list_info.unknown_bins_avg", 0.0);
        features.push("optional_header.dll_characteristics_list_info.unknown_bins_max", 0.0);
        features.push("optional_header.dll_characteristics_list_info.unknown_bins_mode", 0.0);
    }
    
    features.push("optional_header.dll_characteristics_list_info.unknown_count", unknown_bins.len() as f64);
}
