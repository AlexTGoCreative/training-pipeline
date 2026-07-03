//! PE DOS header types
//! 
//! Contains structures for the DOS header (IMAGE_DOS_HEADER)

use serde::{Deserialize, Serialize};

/// DOS header information
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct DosHeaderInfo {
    /// Bytes on last page of file
    pub used_bytes_in_last_page: Option<u16>,
    
    /// Pages in file
    pub file_size_in_pages: Option<u16>,
    
    /// Number of relocations
    pub numberof_relocation: Option<u16>,
    
    /// Size of header in paragraphs
    pub header_size_in_paragraphs: Option<u16>,
    
    /// Minimum extra paragraphs needed
    pub minimum_extra_paragraphs: Option<u16>,
    
    /// Maximum extra paragraphs needed
    pub maximum_extra_paragraphs: Option<u16>,
    
    /// Initial (relative) SS value
    pub initial_relative_ss: Option<u16>,
    
    /// Initial SP value
    pub initial_sp: Option<u16>,
    
    /// Checksum
    pub checksum: Option<u16>,
    
    /// Initial IP value
    pub initial_ip: Option<u16>,
    
    /// Initial (relative) CS value
    pub initial_relative_cs: Option<u16>,
    
    /// File address of relocation table
    pub addressof_relocation_table: Option<u16>,
    
    /// Overlay number
    pub overlay_number: Option<u16>,

    /// File address of new exe header (PE header offset)
    pub addressof_new_exeheader: Option<u32>,
}
