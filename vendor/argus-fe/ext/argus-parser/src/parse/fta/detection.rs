//! FTA-based file-type detection and type-ID normalisation.
//!
//! Provides:
//! - [`detect_file_type_fta`] — call the FTA SDK and return a normalised type string
//! - [`normalise_fta_type_id`] — map SDK type IDs to canonical Argus type names

#[cfg(feature = "diagnostics")]
use std::time::Instant;
use super::builder::build_process_json;
use super::init::{process_fta, is_fta_initialised};
use crate::parse::fta::init::FtaError;

#[cfg(feature = "diagnostics")]
use crate::diagnostics::logging::Logger;

#[cfg(feature = "diagnostics")]
const LOG: Logger = Logger::new("FTA");

/// Detect the file type of the given file using the FTA engine.
///
/// Calls `process` with an empty extension so the SDK performs pure magic-byte
/// detection, then extracts `file_info.typeID` from the result and normalises
/// it via [`normalise_fta_type_id`].
///
/// Returns one of: `"PE"`, `"PDF"`, or the raw uppercase `typeID` for types
/// that have no Argus mapping.
///
/// # Errors
/// Returns [`FtaError::NotInitialised`] if the engine has not been loaded.
/// Returns [`FtaError::Engine`] if the SDK returns a non-zero status code.
pub fn detect_file_type_fta(path: &str) -> Result<String, FtaError> {
    // Check if FTA engine is initialized before attempting detection
    if !is_fta_initialised() {
        return Err(FtaError::NotInitialised);
    }

    #[cfg(feature = "diagnostics")]
    let start = Instant::now();
    let task_json = build_process_json(path, "", "detect");
    let raw = process_fta(&task_json)?;

    let type_id = serde_json::from_str::<serde_json::Value>(&raw)
        .ok()
        .and_then(|v| {
            v.get("file_info")
                .and_then(|fi| fi.get("typeID"))
                .and_then(|t| t.as_str())
                .map(|s| s.to_uppercase())
        })
        .unwrap_or_default();

    let type_str = normalise_fta_type_id(&type_id);

    #[cfg(feature = "diagnostics")]
    LOG.info(&format!(
        "FTA detection, DetectedType='{}', DetectMs='{:.3}'",
        type_str,
        start.elapsed().as_micros() as f64 / 1000.0,
    ));

    Ok(type_str.to_owned())
}

/// Normalise an FTA SDK `typeID` string to a canonical Argus type name.
///
/// The SDK returns fine-grained PE subtypes (`EXE`, `DLL`, `SYS`, `SCR`, …).
/// This function collapses them to the four types Argus can parse.
/// Unknown types are returned unchanged so callers can decide to skip or log.
///
/// | FTA `typeID`                        | Returns  |
/// |-------------------------------------|----------|
/// | `PE`, `EXE`, `DLL`, `SYS`, `SCR`, `OCX`, `CPL`, `COM` | `"PE"` |
/// | `PDF`                               | `"PDF"`  |
/// | anything else                       | unchanged |
pub fn normalise_fta_type_id(type_id: &str) -> &str {
    match type_id {
        "PE" | "EXE" | "DLL" | "SYS" | "SCR" | "OCX" | "CPL" | "COM" | "EXE_SFX" => "PE",
        "PDF"   => "PDF",
        other   => other,
    }
}
