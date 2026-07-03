//! Load Configuration type definitions

use serde::Serialize;

/// Information about the Load Configuration Directory
#[derive(Debug, Serialize, Default)]
pub struct LoadConfigurationInfo {
    /// Structure version (determined by characteristics/size)
    pub version: Option<u32>,

    /// The date and time stamp value
    pub timedatestamp: Option<u32>,

    /// Global flags to clear
    pub global_flags_clear: Option<u32>,

    /// Global flags to set
    pub global_flags_set: Option<u32>,

    /// Process heap flags
    pub process_heap_flags: Option<u32>,

    /// Security cookie VA
    pub security_cookie: Option<u64>,

    /// SE handler table VA (x86 only)
    pub se_handler_table: Option<u64>,

    /// SE handler count (x86 only)
    pub se_handler_count: Option<u64>,

    /// Guard CF function table VA
    pub guard_cf_function_table: Option<u64>,

    /// Guard CF function count
    pub guard_cf_function_count: Option<u64>,

    /// Guard address taken IAT entry count
    pub guard_address_taken_iat_entry_count: Option<u64>,

    /// Guard long jump target count
    pub guard_long_jump_target_count: Option<u64>,

    /// CHPE metadata pointer VA
    pub chpe_metadata_pointer: Option<u64>,

    /// Hot patch table offset
    pub hotpatch_table_offset: Option<u32>,

    /// Enclave configuration pointer VA
    pub enclave_configuration_pointer: Option<u64>,

    /// Volatile metadata pointer VA
    pub volatile_metadata_pointer: Option<u64>,

    /// Guard EH continuation count
    pub guard_eh_continuation_count: Option<u64>,

    /// Guard XFG check function pointer VA
    pub guard_xfg_check_function_pointer: Option<u64>,

    /// Guard XFG dispatch function pointer VA
    pub guard_xfg_dispatch_function_pointer: Option<u64>,

    /// Guard XFG table dispatch function pointer VA
    pub guard_xfg_table_dispatch_function_pointer: Option<u64>,

    /// Code integrity information
    pub code_integrity: CodeIntegrityInfo,

    /// CHPE metadata (for hybrid PE binaries)
    pub chpe_metadata: CHPEMetadataInfo,

    /// Enclave configuration
    pub enclave_configuration: EnclaveConfigurationInfo,

    /// Volatile metadata
    pub volatile_metadata: VolatileMetadataInfo,

    /// Number of Guard CF functions
    pub guard_functions_count: u32,

    /// Number of dynamic relocations (DVRT)
    pub dynamic_relocations_count: u32,
}

/// Code integrity information
#[derive(Debug, Serialize, Default)]
pub struct CodeIntegrityInfo {
    /// Flags indicating CI information availability
    pub flags: Option<u16>,

    /// Catalog (0xFFFF means not available)
    pub catalog: Option<u16>,
}

/// CHPE (Compiled Hybrid PE) metadata information
#[derive(Debug, Serialize, Default)]
pub struct CHPEMetadataInfo {
    /// Version of the structure
    pub version: Option<u32>,

    /// Number of entries in the code map
    pub code_map_count: Option<u32>,
}

/// Enclave configuration information
#[derive(Debug, Serialize, Default)]
pub struct EnclaveConfigurationInfo {
    /// Size of the structure
    pub size: Option<u32>,

    /// Number of imports
    pub number_of_imports: Option<u32>,

    /// Number of threads
    pub number_of_threads: Option<u32>,
}

/// Volatile metadata information
#[derive(Debug, Serialize, Default)]
pub struct VolatileMetadataInfo {
    /// Size of the structure
    pub size: Option<u32>,

    /// Number of access table entries
    pub access_table_count: u32,

    /// Number of info ranges
    pub info_ranges_count: u32,
}
