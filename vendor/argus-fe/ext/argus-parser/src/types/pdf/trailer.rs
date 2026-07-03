use serde::Serialize;

/// Object reference marker — presence indicates the corresponding trailer key
/// (Root / Encrypt) exists; the referenced object's ID and generation number
/// are not needed by any consumer.
#[derive(Debug, Serialize, Clone, Default)]
pub struct TrailerRef {}

/// PDF trailer dictionary information
#[derive(Debug, Serialize, Clone, Default)]
pub struct TrailerInfo {
    /// Number of entries in the cross-reference table (Size)
    pub size: Option<i32>,

    /// Byte offset of the previous cross-reference section (Prev)
    pub prev: Option<i64>,

    /// Reference to the document catalog (Root)
    pub root_ref: Option<TrailerRef>,

    /// Reference to the encryption dictionary (Encrypt)
    pub encrypt_ref: Option<TrailerRef>,

    /// Document identifier array (ID) - hex-encoded byte strings
    pub id: Option<Vec<String>>,
}
