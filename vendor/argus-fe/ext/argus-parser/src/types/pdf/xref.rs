use serde::Serialize;

/// Cross-reference table information
#[derive(Debug, Serialize, Clone, Default)]
pub struct XrefInfo {
    /// Whether document uses xref streams (PDF 1.5+)
    pub uses_xref_streams: bool,
    /// Total number of objects
    pub total_size: u32,
    /// Cross-reference sections
    pub sections: Option<Vec<XrefSection>>,
}

/// A section in the cross-reference table
#[derive(Debug, Serialize, Clone)]
pub struct XrefSection {
    /// Starting object ID for this section
    pub start_id: u32,
    /// Individual xref entries
    pub entries: Option<Vec<XrefEntry>>,
}

/// Individual cross-reference entry
#[derive(Debug, Serialize, Clone)]
pub struct XrefEntry {
    /// Generation number
    pub generation: u16,
    /// Byte offset in file (for normal entries)
    pub offset: Option<u32>,
    /// Whether object is in use
    pub in_use: bool,
    /// Whether object is compressed
    pub compressed: bool,
}

impl XrefInfo {
    /// Create empty xref info structure
    /// Used when starting to build xref data or when no entries exist
    #[inline]
    pub fn empty() -> Self {
        Self {
            uses_xref_streams: false,
            total_size: 0,
            sections: None,
        }
    }
}

impl XrefSection {
    /// Create new section starting at given object ID
    /// Sections group consecutive object IDs together
    #[inline]
    pub fn new(start_id: u32) -> Self {
        Self {
            start_id,
            entries: Some(Vec::new()),
        }
    }
}

impl XrefEntry {
    /// Create a normal (uncompressed) entry
    /// These are traditional PDF objects stored directly in the file
    ///
    /// Fields set:
    /// - offset: Some(offset) - byte position in file
    /// - in_use: true - object exists and is active
    /// - compressed: false - not in an object stream
    #[inline]
    pub fn normal(offset: u32, generation: u16) -> Self {
        Self {
            generation,
            offset: Some(offset),
            in_use: true,
            compressed: false,
        }
    }

    /// Create a compressed entry (PDF 1.5+)
    /// These objects are stored inside an object stream for space efficiency
    ///
    /// Fields set:
    /// - generation: 0 - compressed objects always have generation 0
    /// - offset: None - no direct file offset (inside stream)
    /// - in_use: true - object exists
    /// - compressed: true - stored in object stream
    #[inline]
    pub fn compressed(_container: u32, _index: u16) -> Self {
        Self {
            generation: 0,
            offset: None,
            in_use: true,
            compressed: true,
        }
    }

    /// Create a free (deleted/unused) entry
    /// These are slots that were used but are now available for reuse
    ///
    /// Fields set:
    /// - offset: None - no file position (unused)
    /// - in_use: false - slot is free
    /// - compressed: false - not applicable
    #[inline]
    pub fn free(generation: u16) -> Self {
        Self {
            generation,
            offset: None,
            in_use: false,
            compressed: false,
        }
    }
}