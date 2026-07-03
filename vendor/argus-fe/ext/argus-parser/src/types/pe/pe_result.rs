//! PE inspection result top-level structure


use serde::{Serialize};
// use super::{SignatureInfo};

use crate::types::pe::dos_header::DosHeaderInfo;
use crate::types::pe::header::HeaderInfo;
use crate::types::pe::optional_header::OptionalHeaderInfo;
use crate::types::pe::data_directories::DataDirectoryInfo;
use crate::types::pe::sections::SectionInfo;
use crate::types::pe::imports::ImportInfo;
use crate::types::pe::delay_imports::DelayImportInfo;
use crate::types::pe::tls::TLSInfo;
use crate::types::pe::relocations::RelocationInfo;
use crate::types::pe::exports::ExportInfo;
use crate::types::pe::debug::DebugInfo;
use crate::types::pe::signatures::SignatureInfo;
use crate::types::pe::resources::ResourcesInfo;
use crate::types::pe::rich_header::RichHeaderInfo;
use crate::types::pe::load_configuration::LoadConfigurationInfo;
use crate::types::pe::exceptions::ExceptionInfo;
use crate::types::pe::symbols::SymbolInfo;
use crate::types::pe::overlay::OverlayInfo;
use crate::parse::formats::pe::anomalies::PeAnomalies;

/// PE data structure containing all PE information
#[derive(Debug, Serialize, Default)]
pub struct PEData {
    /// Architecture (e.g., "x86", "x64", "ARM", "ARM64")
    pub architecture: &'static str,
    
    /// Whether this is a DLL
    pub is_dll: bool,
    
    /// Entry point RVA (Relative Virtual Address)
    pub entry_point: u32,
    
    /// DOS header information
    pub dos_header: DosHeaderInfo,
    
    /// Rich Header information (may be empty if not present)
    pub rich_header: RichHeaderInfo,
    
    /// PE header information
    pub header: HeaderInfo,
    
    /// Optional header information
    pub optional_header: OptionalHeaderInfo,
    
    /// Data directories
    pub data_directories: Vec<DataDirectoryInfo>,
    
    /// Section information
    pub sections: Vec<SectionInfo>,

    /// Imports from external libraries
    pub imports: Vec<ImportInfo>,
    
    /// Delay-loaded imports from external libraries
    pub delay_imports: Vec<DelayImportInfo>,
    
    /// Thread Local Storage information
    pub tls: TLSInfo,
    
    /// Base relocations
    pub relocations: Vec<RelocationInfo>,
    
    /// Export table information
    pub exports: ExportInfo,
    
    /// Debug information
    pub debug: DebugInfo,
    
    /// Load configuration information
    pub load_configuration: LoadConfigurationInfo,
    
    /// Exception/Unwind information
    pub exceptions: Vec<ExceptionInfo>,
    
    /// Signature information (empty if not signed)
    pub signatures: Vec<SignatureInfo>,
    
    /// Resource information
    pub resources: ResourcesInfo,
    
    /// COFF symbol table
    pub symbols: Vec<SymbolInfo>,
    
    /// Overlay data information
    pub overlay: OverlayInfo,

    /// Raw-bytes structural anomaly flags — populated on every successful
    /// parse (both LIEF and raw fallback).  Captures spec violations that
    /// are features, not errors (e.g. e_lfanew overlap, zero sections).
    pub anomalies: PeAnomalies,
}

/// Wrapper for PE inspection result
#[derive(Debug, Serialize, Default)]
pub struct FileInfoPE {
    /// All PE data nested under the 'pe' field
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pe: Option<PEData>,
}
