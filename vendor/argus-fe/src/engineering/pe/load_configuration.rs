//! Load Configuration feature extraction for PE files
//!
//! Extracts features from the PE Load Configuration directory.
//! Mirrors the Python `extract_load_config_info` and
//! `extract_load_config_security_info` functions.

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::toolkit::math;

/// Extract load configuration features from PE data
pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(33);
    let lc = &pe_data.load_configuration;

    // -------------------------------------------------------------------------
    // Structure-level features (extract_load_config_info)
    // Compute all values first, then push in ALPHABETICAL order
    // -------------------------------------------------------------------------

    let version = lc.version.unwrap_or(0) as f64;

    let ts = lc.timedatestamp.unwrap_or(0);
    let timestamp_is_zero = if ts == 0 { 1.0 } else { 0.0 };
    let timestamp_log = math::log_i64((ts + 1) as i64, 10.0);

    let gf_clear = lc.global_flags_clear.unwrap_or(0);
    let gf_set = lc.global_flags_set.unwrap_or(0);
    let global_flags_clear_nonzero = if gf_clear != 0 { 1.0 } else { 0.0 };
    let global_flags_set_nonzero = if gf_set != 0 { 1.0 } else { 0.0 };

    let heap_flags = lc.process_heap_flags.unwrap_or(0);
    let process_heap_flags_nonzero = if heap_flags != 0 { 1.0 } else { 0.0 };

    let has_security_cookie = if lc.security_cookie.unwrap_or(0) != 0 { 1.0 } else { 0.0 };
    let has_se_handler_table = if lc.se_handler_table.unwrap_or(0) != 0 { 1.0 } else { 0.0 };

    let se_count = lc.se_handler_count.unwrap_or(0);
    let se_handler_count = se_count as f64;
    let se_handler_count_log = math::log_i64((se_count + 1) as i64, 10.0);

    let has_guard_cf = if lc.guard_cf_function_table.unwrap_or(0) != 0 { 1.0 } else { 0.0 };

    let cf_count = lc.guard_cf_function_count.unwrap_or(0);
    let guard_cf_function_count = cf_count as f64;
    let guard_cf_function_count_log = math::log_i64((cf_count + 1) as i64, 10.0);

    let guard_iat_entry_count = lc.guard_address_taken_iat_entry_count.unwrap_or(0) as f64;
    let guard_long_jump_target_count = lc.guard_long_jump_target_count.unwrap_or(0) as f64;
    let guard_eh_continuation_count = lc.guard_eh_continuation_count.unwrap_or(0) as f64;

    let has_xfg = lc.guard_xfg_check_function_pointer.unwrap_or(0) != 0
        || lc.guard_xfg_dispatch_function_pointer.unwrap_or(0) != 0
        || lc.guard_xfg_table_dispatch_function_pointer.unwrap_or(0) != 0;
    let has_xfg_val = if has_xfg { 1.0 } else { 0.0 };
    let has_hotpatch = if lc.hotpatch_table_offset.unwrap_or(0) != 0 { 1.0 } else { 0.0 };

    // Push in alphabetical order
    features.push("load_configuration.load_config_info.global_flags_clear_nonzero", global_flags_clear_nonzero);
    features.push("load_configuration.load_config_info.global_flags_set_nonzero", global_flags_set_nonzero);
    features.push("load_configuration.load_config_info.guard_cf_function_count", guard_cf_function_count);
    features.push("load_configuration.load_config_info.guard_cf_function_count_log", guard_cf_function_count_log);
    features.push("load_configuration.load_config_info.guard_eh_continuation_count", guard_eh_continuation_count);
    features.push("load_configuration.load_config_info.guard_iat_entry_count", guard_iat_entry_count);
    features.push("load_configuration.load_config_info.guard_long_jump_target_count", guard_long_jump_target_count);
    features.push("load_configuration.load_config_info.has_guard_cf", has_guard_cf);
    features.push("load_configuration.load_config_info.has_hotpatch", has_hotpatch);
    features.push("load_configuration.load_config_info.has_se_handler_table", has_se_handler_table);
    features.push("load_configuration.load_config_info.has_security_cookie", has_security_cookie);
    features.push("load_configuration.load_config_info.has_xfg", has_xfg_val);
    features.push("load_configuration.load_config_info.process_heap_flags_nonzero", process_heap_flags_nonzero);
    features.push("load_configuration.load_config_info.se_handler_count", se_handler_count);
    features.push("load_configuration.load_config_info.se_handler_count_log", se_handler_count_log);
    features.push("load_configuration.load_config_info.timestamp_is_zero", timestamp_is_zero);
    features.push("load_configuration.load_config_info.timestamp_log", timestamp_log);
    features.push("load_configuration.load_config_info.version", version);

    // -------------------------------------------------------------------------
    // Security sub-structure features (extract_load_config_security_info)
    // Compute all values first, then push in ALPHABETICAL order
    // -------------------------------------------------------------------------

    let ci_flags = lc.code_integrity.flags.unwrap_or(0);
    let has_code_integrity = ci_flags != 0;
    let has_code_integrity_val = if has_code_integrity { 1.0 } else { 0.0 };

    let ci_catalog = lc.code_integrity.catalog.unwrap_or(0);
    let code_integrity_has_catalog = if ci_catalog != 0 && ci_catalog != 0xFFFF { 1.0 } else { 0.0 };

    let guard_funcs_count = lc.guard_functions_count;
    let guard_functions_count = guard_funcs_count as f64;
    let guard_functions_count_log = math::log_i64((guard_funcs_count + 1) as i64, 10.0);

    let dvrt_count = lc.dynamic_relocations_count;
    let dynamic_relocations_count = dvrt_count as f64;
    let has_dynamic_relocations = if dvrt_count > 0 { 1.0 } else { 0.0 };

    // version is not 0 includes None (None is not 0) or non-zero values
    let has_chpe = lc.chpe_metadata.version.map_or(true, |v| v != 0)
        || lc.chpe_metadata_pointer.map_or(false, |p| p != 0);
    let has_chpe_metadata = if has_chpe { 1.0 } else { 0.0 };
    let chpe_code_map_count = if has_chpe { lc.chpe_metadata.code_map_count.unwrap_or(0) as f64 } else { 0.0 };

    // size is not 0 includes None (None is not 0) or non-zero values
    let has_enclave = lc.enclave_configuration.size.map_or(true, |s| s != 0)
        || lc.enclave_configuration_pointer.map_or(false, |p| p != 0);
    let has_enclave_config = if has_enclave { 1.0 } else { 0.0 };
    let enclave_num_imports = if has_enclave { lc.enclave_configuration.number_of_imports.unwrap_or(0) as f64 } else { 0.0 };
    let enclave_num_threads = if has_enclave { lc.enclave_configuration.number_of_threads.unwrap_or(0) as f64 } else { 0.0 };

    // size is not 0 includes None (None is not 0) or non-zero values
    let has_volatile = lc.volatile_metadata.size.map_or(true, |s| s != 0)
        || lc.volatile_metadata_pointer.map_or(false, |p| p != 0);
    let has_volatile_metadata = if has_volatile { 1.0 } else { 0.0 };
    let volatile_access_table_count = if has_volatile { lc.volatile_metadata.access_table_count as f64 } else { 0.0 };
    let volatile_info_ranges_count = if has_volatile { lc.volatile_metadata.info_ranges_count as f64 } else { 0.0 };

    let security_count =
        u32::from(has_code_integrity)
        + u32::from(lc.security_cookie.unwrap_or(0) != 0)
        + u32::from(lc.se_handler_table.unwrap_or(0) != 0)
        + u32::from(lc.guard_cf_function_table.unwrap_or(0) != 0)
        + u32::from(has_xfg);
    let security_mitigations_count = security_count as f64;

    // Push in alphabetical order
    features.push("load_configuration.load_config_security_info.chpe_code_map_count", chpe_code_map_count);
    features.push("load_configuration.load_config_security_info.code_integrity_has_catalog", code_integrity_has_catalog);
    features.push("load_configuration.load_config_security_info.dynamic_relocations_count", dynamic_relocations_count);
    features.push("load_configuration.load_config_security_info.enclave_num_imports", enclave_num_imports);
    features.push("load_configuration.load_config_security_info.enclave_num_threads", enclave_num_threads);
    features.push("load_configuration.load_config_security_info.guard_functions_count", guard_functions_count);
    features.push("load_configuration.load_config_security_info.guard_functions_count_log", guard_functions_count_log);
    features.push("load_configuration.load_config_security_info.has_chpe_metadata", has_chpe_metadata);
    features.push("load_configuration.load_config_security_info.has_code_integrity", has_code_integrity_val);
    features.push("load_configuration.load_config_security_info.has_dynamic_relocations", has_dynamic_relocations);
    features.push("load_configuration.load_config_security_info.has_enclave_config", has_enclave_config);
    features.push("load_configuration.load_config_security_info.has_volatile_metadata", has_volatile_metadata);
    features.push("load_configuration.load_config_security_info.security_mitigations_count", security_mitigations_count);
    features.push("load_configuration.load_config_security_info.volatile_access_table_count", volatile_access_table_count);
    features.push("load_configuration.load_config_security_info.volatile_info_ranges_count", volatile_info_ranges_count);

    features
}
