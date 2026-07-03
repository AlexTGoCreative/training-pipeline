//! Types for PE delayed import information

use serde::{Serialize, Deserialize};

/// Information about a delay-loaded DLL import
#[derive(Debug, Serialize, Deserialize)]
pub struct DelayImportInfo {
    /// Library name (e.g. `kernel32.dll`)
    pub name: Option<String>,
    
    /// Reserved, should be 0 according to PE specifications
    pub attribute: Option<u32>,

    /// RVA of the unload delay-load import address table (0 if not present)
    pub unload_info_table: Option<u32>,
    
    /// Timestamp of the DLL to which this image has been bound
    pub timestamp: Option<u32>,
    
    /// List of imported function entries
    pub entries: Vec<DelayImportEntryInfo>,
}

/// Information about a single delayed import entry (function)
#[derive(Debug, Serialize, Deserialize)]
pub struct DelayImportEntryInfo {
    /// Name of the imported function
    pub name: Option<String>,

    /// True if imported by ordinal rather than by name
    pub is_ordinal: Option<bool>,
}
