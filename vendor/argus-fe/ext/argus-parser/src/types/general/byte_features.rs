//! Byte-level feature types (file-type agnostic)
//!
//! These features can be extracted from any binary file regardless of format.

use serde::Serialize;

/// Byte-level features from file content
#[derive(Debug, Serialize)]
pub struct ByteFeatures {
    /// Byte histogram features (266 dimensions: size + 256 histogram + 9 stats)
    pub histogram: Vec<f64>,
    
    /// Byte entropy histogram features (260 dimensions: 16x16 matrix + 4 stats)
    pub entropy_histogram: Vec<f64>,
    
    /// Shannon entropy (single value: 0.0 to 8.0)
    pub shannon_entropy: f64,
}
