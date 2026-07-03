//! PE section type definitions

use serde::{Serialize};

/// Information about a PE section
#[derive(Debug, Serialize, Default, Clone)]
pub struct SectionInfo {
    /// Section name (e.g., ".text", ".data", ".rdata")
    pub name: Option<String>,
    
    /// Virtual address where the section is loaded in memory
    pub virtual_address: Option<u64>,
    
    /// Size of the section when loaded in memory
    pub virtual_size: Option<u32>,
    
    /// File offset to the section's raw data
    pub pointerto_raw_data: Option<u32>,
    
    /// Size of the section's raw data in the file
    pub sizeof_raw_data: Option<u32>,
    
    /// Number of relocations (usually 0 for modern PEs)
    pub numberof_relocations: Option<u16>,
    
    /// Number of line numbers (deprecated, usually 0)
    pub numberof_line_numbers: Option<u16>,
    
    /// Human-readable list of characteristics
    pub characteristics_list: Vec<&'static str>,
}
