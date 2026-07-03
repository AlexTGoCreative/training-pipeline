//! Import information structures

use serde::{Deserialize, Serialize};

/// Information about an imported entry (function or ordinal)
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct ImportEntryInfo {
    /// Entry name (function name)
    pub name: Option<String>,

    /// Whether this is an ordinal import
    pub is_ordinal: Option<bool>,
}

/// Information about an imported library
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct ImportInfo {
    /// Library name (DLL name)
    pub name: Option<String>,

    /// Timestamp value
    pub timedatestamp: Option<u32>,

    /// Imported entries (functions/ordinals)
    pub entries: Vec<ImportEntryInfo>,
}
