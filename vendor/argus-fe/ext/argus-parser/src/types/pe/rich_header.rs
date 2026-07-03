//! Rich Header type definitions

use serde::{Deserialize, Serialize};

/// Information about a Rich Header entry
#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct RichHeaderEntry {
    /// Product ID
    pub id: Option<u16>,
    
    /// Build ID
    pub build_id: Option<u16>,
    
    /// Count of occurrences
    pub count: Option<u32>,
}

/// Information about the Rich Header
#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct RichHeaderInfo {
    /// List of Rich Header entries
    pub entries: Vec<RichHeaderEntry>,
}
