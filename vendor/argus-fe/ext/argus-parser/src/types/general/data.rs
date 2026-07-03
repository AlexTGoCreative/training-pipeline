//! Generic DATA file result structure.
//!
//! Used when the FTA engine detects a file as `"DATA"` — i.e. a binary that
//! is not a recognised PE / ELF / MachO / PDF. No format-specific fields are
//! available; all useful information is carried by `ParseResult.common_data`
//! and `ParseResult.byte_features`.

use serde::Serialize;

/// Top-level result for files detected as generic DATA.
///
/// Contains no format-specific fields. Callers can pattern-match on
/// `ParsedData::Data(_)` to distinguish this case and then use the
/// `common_data` and `byte_features` fields of `ParseResult` for analysis.
#[derive(Debug, Serialize, Default)]
pub struct FileInfoData {}
