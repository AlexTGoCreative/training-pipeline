//! PE header types
//! 
//! Contains structures for the header (IMAGE_FILE_HEADER)

use serde::{Serialize};

/// Header information
#[derive(Debug, Serialize, Default)]
pub struct HeaderInfo {
    
    /// Machine type
    pub machine: Option<u32>,
    
    /// Number of sections
    pub number_of_sections: Option<u16>,
    
    /// Time date stamp
    pub time_date_stamp: Option<u32>,
    
    /// Pointer to symbol table
    pub pointer_to_symbol_table: Option<u32>,
    
    /// Number of symbols
    pub number_of_symbols: Option<u32>,
    
    /// Size of optional header
    pub size_of_optional_header: Option<u16>,
    
    /// Characteristics (raw value)
    pub characteristics: Option<u32>,
    
    /// Characteristics list (human-readable flags)
    pub characteristics_list: Vec<&'static str>,
}