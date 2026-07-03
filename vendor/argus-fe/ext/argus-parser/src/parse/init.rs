//! Parser initialization

/// Initialize the parser: suppress LIEF logging and optionally initialise
/// the FTA engine.
///
/// FTA: only initialised when the crate is built with `--features fta`.
/// Extracts the embedded engine to `/tmp/argus_fta/` on first call (no-op if
/// already initialised).
///
/// Pass any string (including `""`) for backward compatibility — the argument
/// is accepted but ignored (previously used for YARA rule loading).
pub fn init_parser(_rules_dir: &str) -> Result<(), Box<dyn std::error::Error>> {
    lief::logging::disable();

    #[cfg(feature = "fta")]
    crate::parse::fta::setup::setup_and_init_fta()
        .map_err(|e| format!("FTA engine failed to initialise: {e}"))?;

    Ok(())
}

/// Cleanup and deinitialise the FTA engine if running.
///
/// Call this at application shutdown to free resources.
pub fn deinit_parser() {
    #[cfg(feature = "fta")]
    let _ = crate::parse::fta::init::deinit_fta();
}
