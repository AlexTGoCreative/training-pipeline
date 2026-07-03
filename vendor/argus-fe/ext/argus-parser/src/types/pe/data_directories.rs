//! PE Data directories types
//! 
//! Contains structures for the data directories (IMAGE_DATA_DIRECTORY)

use serde::{Deserialize, Serialize};

/// Data directory information
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct DataDirectoryInfo {
    /// Type of the data directory (EXPORT_TABLE, IMPORT_TABLE, etc.)
    pub r#type: Option<&'static str>,
    
    /// Relative Virtual Address where the data are located
    pub rva: Option<u32>,
    
    /// Size of the data referenced by this directory
    pub size: Option<u32>,
}