//! Types for PE debug information

use serde::Serialize;

/// Top-level debug information structure
#[derive(Debug, Serialize, Default)]
pub struct DebugInfo {
    pub code_view: DebugEntryCodeView,
    pub pogo: DebugEntryPogo,
    pub repro: DebugEntryRepro,
    pub pdb_checksum: DebugEntryPdbChecksum,
    pub vc_feature: DebugEntryVcFeature,
    pub ex_dll_characteristics: DebugEntryExDllCharacteristics,
    pub fpo: DebugEntryFpo,
    pub generic: DebugEntryGeneric,
}

/// CodeView debug entry
#[derive(Debug, Serialize, Default)]
pub struct DebugEntryCodeView {
    pub debug_type: Option<&'static str>,
    pub sizeof_data: Option<u32>,
    pub guid: Option<String>,
    pub age: Option<u32>,
    pub filename: Option<String>,
}

/// POGO debug entry
#[derive(Debug, Serialize, Default)]
pub struct DebugEntryPogo {
    pub debug_type: Option<&'static str>,
    pub sizeof_data: Option<u32>,
    pub entries: Vec<PogoEntryInfo>,
}

/// Repro debug entry
#[derive(Debug, Serialize, Default)]
pub struct DebugEntryRepro {
    pub debug_type: Option<&'static str>,
    pub sizeof_data: Option<u32>,
}

/// PDB Checksum debug entry
#[derive(Debug, Serialize, Default)]
pub struct DebugEntryPdbChecksum {
    pub debug_type: Option<&'static str>,
    pub sizeof_data: Option<u32>,
    pub algorithm: Option<&'static str>,
}

/// VC Feature debug entry
#[derive(Debug, Serialize, Default)]
pub struct DebugEntryVcFeature {
    pub debug_type: Option<&'static str>,
    pub sizeof_data: Option<u32>,
    pub pre_vcpp: Option<u32>,
    pub c_cpp: Option<u32>,
    pub gs: Option<u32>,
    pub sdl: Option<u32>,
    pub guards: Option<u32>,
}

/// Extended DLL Characteristics debug entry
#[derive(Debug, Serialize, Default)]
pub struct DebugEntryExDllCharacteristics {
    pub debug_type: Option<&'static str>,
    pub sizeof_data: Option<u32>,
    pub extended_characteristics: Vec<&'static str>,
}

/// FPO debug entry
#[derive(Debug, Serialize, Default)]
pub struct DebugEntryFpo {
    pub debug_type: Option<&'static str>,
    pub sizeof_data: Option<u32>,
    pub entries: Vec<FPOEntryInfo>,
}

/// Generic debug entry (for types without specialized parsing)
#[derive(Debug, Serialize, Default)]
pub struct DebugEntryGeneric {
    pub debug_type: Option<&'static str>,
    pub sizeof_data: Option<u32>,
}

/// Single POGO entry
#[derive(Debug, Serialize, Default)]
pub struct PogoEntryInfo {
    /// Size of the entry
    pub size: Option<u32>,
    
    /// Name of the entry
    pub name: Option<String>,
}

/// Single FPO entry
#[derive(Debug, Serialize, Default)]
pub struct FPOEntryInfo {
    /// Number of bytes in the function
    pub proc_size: Option<u32>,

    /// Number of local variables
    pub nb_locals: Option<u32>,

    /// Number of bytes in function prolog
    pub prolog_size: Option<u16>,

    /// Whether function uses SEH
    pub use_seh: Option<bool>,

    /// Whether EBP register has been allocated
    pub use_bp: Option<bool>,
}
