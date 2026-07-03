//! Types for PE relocation information

use serde::Serialize;

/// Information about a base relocation block
#[derive(Debug, Serialize)]
pub struct RelocationInfo {
    /// Total number of bytes in the base relocation block
    pub block_size: Option<u32>,
    
    /// List of relocation entries in this block
    pub entries: Vec<RelocationEntryInfo>,
}

/// Information about a single relocation entry
#[derive(Debug, Serialize)]
pub struct RelocationEntryInfo {
    /// Type of the relocation (e.g., "HIGHLOW", "DIR64", "ABS")
    pub reloc_type: Option<&'static str>,
}
