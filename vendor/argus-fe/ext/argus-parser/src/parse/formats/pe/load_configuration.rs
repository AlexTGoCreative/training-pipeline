//! Load Configuration extraction module
//!
//! Extracts Load Configuration Directory information from PE binaries.
//! Only fields actually consumed by feature engineering are retained; several
//! upstream LIEF fields are collapsed to a count (`_count`) where only the
//! number of entries is ever read downstream.

use lief::pe::Binary;
use lief::pe::load_configuration::CHPEMetadata;
use crate::types::pe::load_configuration::*;
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Extract Load Configuration information from a PE binary
///
/// Returns LoadConfigurationInfo with default values if not present.
pub fn extract_load_configuration(pe: &Binary, error_collector: &mut ErrorCollector) -> LoadConfigurationInfo {
    let load_config = collect_component_part(BinaryComponent::PELoadConfiguration, error_collector, || {
        pe.load_configuration()
    });

    match load_config {
        Some(config) => {
            LoadConfigurationInfo {
                version: Some(config.size()),
                timedatestamp: Some(config.timedatestamp()),
                global_flags_clear: Some(config.global_flags_clear()),
                global_flags_set: Some(config.global_flags_set()),
                process_heap_flags: Some(config.process_heap_flags()),
                security_cookie: Some(config.security_cookie()),
                se_handler_table: config.se_handler_table(),
                se_handler_count: config.se_handler_count(),
                guard_cf_function_table: config.guard_cf_function_table(),
                guard_cf_function_count: config.guard_cf_function_count(),
                guard_address_taken_iat_entry_count: config.guard_address_taken_iat_entry_count(),
                guard_long_jump_target_count: config.guard_long_jump_target_count(),
                chpe_metadata_pointer: config.chpe_metadata_pointer(),
                hotpatch_table_offset: config.hotpatch_table_offset(),
                enclave_configuration_pointer: config.enclave_configuration_ptr(),
                volatile_metadata_pointer: config.volatile_metadata_pointer(),
                guard_eh_continuation_count: config.guard_eh_continuation_count(),
                guard_xfg_check_function_pointer: config.guard_xfg_check_function_pointer(),
                guard_xfg_dispatch_function_pointer: config.guard_xfg_dispatch_function_pointer(),
                guard_xfg_table_dispatch_function_pointer: config.guard_xfg_table_dispatch_function_pointer(),
                code_integrity: extract_code_integrity(&config),
                chpe_metadata: extract_chpe_metadata(&config),
                enclave_configuration: extract_enclave_configuration(&config),
                volatile_metadata: extract_volatile_metadata(&config),
                guard_functions_count: config.guard_cf_functions().count() as u32,
                dynamic_relocations_count: config.dynamic_relocations().count() as u32,
            }
        }
        None => LoadConfigurationInfo::default(),
    }
}

/// Extract code integrity information
fn extract_code_integrity(config: &lief::pe::LoadConfiguration) -> CodeIntegrityInfo {
    match config.code_integrity() {
        Some(ci) => CodeIntegrityInfo {
            flags: Some(ci.flags()),
            catalog: Some(ci.catalog()),
        },
        None => CodeIntegrityInfo::default(),
    }
}

/// Extract CHPE metadata information
fn extract_chpe_metadata(config: &lief::pe::LoadConfiguration) -> CHPEMetadataInfo {
    match config.chpe_metadata() {
        Some(chpe) => {
            use lief::pe::load_configuration::AsCHPEMetadata;
            match chpe {
                CHPEMetadata::ARM64(arm64) => CHPEMetadataInfo {
                    version: Some(arm64.version()),
                    code_map_count: Some(arm64.code_map_count()),
                },
                CHPEMetadata::X86(x86) => CHPEMetadataInfo {
                    version: Some(x86.version()),
                    code_map_count: Some(x86.chpe_code_address_range_count()),
                },
            }
        }
        None => CHPEMetadataInfo::default(),
    }
}

/// Extract enclave configuration information
fn extract_enclave_configuration(config: &lief::pe::LoadConfiguration) -> EnclaveConfigurationInfo {
    match config.enclave_config() {
        Some(enclave) => EnclaveConfigurationInfo {
            size: Some(enclave.size()),
            number_of_imports: Some(enclave.nb_imports()),
            number_of_threads: Some(enclave.nb_threads()),
        },
        None => EnclaveConfigurationInfo::default(),
    }
}

/// Extract volatile metadata information
fn extract_volatile_metadata(config: &lief::pe::LoadConfiguration) -> VolatileMetadataInfo {
    match config.volatile_metadata() {
        Some(volatile) => VolatileMetadataInfo {
            size: Some(volatile.size()),
            access_table_count: volatile.access_table().len() as u32,
            info_ranges_count: volatile.info_ranges().count() as u32,
        },
        None => VolatileMetadataInfo::default(),
    }
}
