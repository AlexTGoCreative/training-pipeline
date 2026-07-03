//! Types for PE Thread Local Storage (TLS) information

use serde::{Serialize, Deserialize};

/// Information about PE Thread Local Storage
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct TLSInfo {
    /// List of TLS callback function addresses (called before any other functions)
    pub callbacks: Vec<u64>,

    /// Size in bytes of zero padding after data_template
    pub sizeof_zero_fill: Option<u32>,
    
    /// Alignment and characteristics flags
    pub characteristics: Option<u32>,
    
    /// Range of addresses where data_template is located (start, end)
    pub addressof_raw_data: Option<(u64, u64)>,
    
    /// Initial content used to initialize TLS data (hex encoded)
    pub data_template: Option<String>,
}
