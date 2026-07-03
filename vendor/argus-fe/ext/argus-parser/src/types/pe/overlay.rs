//! Overlay information structures

use serde::{Deserialize, Serialize};

/// Information about overlay data appended to the PE file
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct OverlayInfo {
    /// Offset in the file where overlay data starts
    pub offset: Option<u64>,
    
    /// Size of the overlay data in bytes
    pub size: Option<u64>,
}
