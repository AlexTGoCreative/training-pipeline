//! Types for PE export information

use serde::{Serialize, Deserialize};

/// Information about the PE export table
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct ExportInfo {
    /// Export flags (reserved, should be 0)
    pub export_flags: Option<u32>,
    
    /// Time and date the export data was created
    pub timestamp: Option<u32>,
    
    /// Major version number
    pub major_version: Option<u16>,
    
    /// Minor version number
    pub minor_version: Option<u16>,
    
    /// Starting number for exports (usually 1)
    pub ordinal_base: Option<u32>,
    
    /// Name of the library being exported (e.g., "KERNEL32.dll")
    pub name: Option<String>,
    
    /// Number of entries in the export address table
    pub export_addr_table_cnt: Option<u32>,

    /// Number of exports by name
    pub names_addr_table_cnt: Option<u32>,

    /// List of exported entries
    pub entries: Vec<ExportEntryInfo>,
}

/// Information about a single exported entry
#[derive(Debug, Serialize, Deserialize)]
pub struct ExportEntryInfo {
    /// Name of the exported symbol
    pub name: Option<String>,

    /// Whether this entry is external to the DLL
    pub is_extern: Option<bool>,
    
    /// Forward information (library and function) if this is a forwarded export
    pub forward_information: Option<ForwardInformation>,
}

/// Forward information for exported entries
#[derive(Debug, Serialize, Deserialize)]
pub struct ForwardInformation {
    /// Library name that contains the forwarded export
    pub library: Option<String>,
}
