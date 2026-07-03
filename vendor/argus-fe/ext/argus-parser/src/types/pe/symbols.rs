//! Symbol information structures

use serde::{Deserialize, Serialize};

/// Information about a COFF symbol in a PE binary
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct SymbolInfo {
    /// Symbol name
    pub name: Option<String>,
    
    /// Symbol value (interpretation depends on storage class, usually an address)
    pub value: Option<u64>,
    
    /// Section number (1-based index, 0 means undefined, -1 means absolute, -2 means debug)
    pub section_number: Option<i16>,
    
    /// Type information (base type and complex type encoded)
    pub r#type: Option<u16>,
    
    /// Storage class indicating what kind of definition this symbol represents
    pub storage_class: Option<&'static str>,
    
    /// Number of auxiliary symbol table entries following this symbol
    pub number_of_aux_symbols: Option<u8>,
}
