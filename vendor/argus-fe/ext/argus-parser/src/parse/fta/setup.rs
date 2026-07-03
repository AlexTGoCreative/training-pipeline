//! FTA engine extraction and initialisation.
//!
//! `build.rs` zips `sdk/fta/v7.7.2/linux` (or `win`) and bakes the bytes
//! into the binary at compile time.  This module extracts those bytes to
//! `/tmp/argus_fta/` on first use and hands the engine path to the SDK.
//!
//! The only env var consumed at **runtime** is `FTA_ENGINE_DIR`, which lets
//! you point at an engine on disk without rebuilding (mainly for development):
//!   FTA_ENGINE_DIR=/my/engine/dir  (must contain oms_engine.so / .dll)

use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[cfg(feature = "diagnostics")]
use crate::diagnostics::logging::Logger;

#[cfg(feature = "diagnostics")]
const LOG: Logger = Logger::new("FTA");

// ---------------------------------------------------------------------------
// Embedded engine bytes (baked in at compile time by build.rs)
// ---------------------------------------------------------------------------

/// The full FTA engine directory, zipped and embedded at compile time.
pub static ENGINE_BYTES: &[u8] = include_bytes!(env!("FTA_ENGINE_BINARY"));

/// Path to the extracted engine binary for the lifetime of the process.
/// Kept in a `OnceLock` so the engine is extracted exactly once.
static ENGINE_PATH: OnceLock<PathBuf> = OnceLock::new();

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Env var: override the engine directory at runtime (skips embedded bytes).
pub const ENV_ENGINE_DIR: &str = "FTA_ENGINE_DIR";

#[cfg(target_os = "windows")]
const ENGINE_FILENAME: &str = "oms_engine.dll";
#[cfg(target_os = "linux")]
const ENGINE_FILENAME: &str = "oms_engine.so";

// ---------------------------------------------------------------------------
// Error
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum FtaSetupError {
    /// The engine was not found under the `FTA_ENGINE_DIR` override path.
    EngineNotFound { searched_in: PathBuf },
    /// A filesystem operation failed.
    Io(std::io::Error),
    /// The FTA engine failed to initialise (SDK error).
    InitFailed(String),
}

impl std::fmt::Display for FtaSetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FtaSetupError::EngineNotFound { searched_in } => write!(
                f,
                "FTA: '{}' not found under '{}'",
                ENGINE_FILENAME,
                searched_in.display(),
            ),
            FtaSetupError::Io(e)           => write!(f, "FTA: IO error: {e}"),
            FtaSetupError::InitFailed(msg) => write!(f, "FTA: engine init failed: {msg}"),
        }
    }
}

impl std::error::Error for FtaSetupError {}
impl From<std::io::Error> for FtaSetupError {
    fn from(e: std::io::Error) -> Self { FtaSetupError::Io(e) }
}

// ---------------------------------------------------------------------------
// Public(crate) API — called from init_parser
// ---------------------------------------------------------------------------

/// Extract the embedded engine (if not already done) and initialise the SDK.
///
/// Called automatically by [`crate::parse::init::init_parser`] — callers do
/// not need to invoke this directly.
pub(crate) fn setup_and_init_fta() -> Result<(), FtaSetupError> {
    let engine_path = get_engine_path()?;

    #[cfg(feature = "diagnostics")]
    eprintln!("[fta] engine: {}", engine_path.display());

    // On Linux, pre-load companion shared libraries so the dynamic linker
    // finds them when oms_engine.so is opened.
    #[cfg(target_os = "linux")]
    if let Some(lib_dir) = engine_path.parent() {
        preload_companion_libs(lib_dir);
    }

    let tmp = std::env::temp_dir().to_string_lossy().into_owned();
    let init_json = crate::parse::fta::builder::build_init_json("5.8.0", 20, &tmp, &tmp);
    crate::parse::fta::init::init_fta(&engine_path.to_string_lossy(), &init_json)
        .map_err(|e| FtaSetupError::InitFailed(e.to_string()))?;

    #[cfg(feature = "diagnostics")]
    LOG.info("FTA engine initialised");

    Ok(())
}

// ---------------------------------------------------------------------------
// Internal
// ---------------------------------------------------------------------------

fn get_engine_path() -> Result<PathBuf, FtaSetupError> {
    // Runtime override — useful for dev/testing without a rebuild.
    if let Ok(dir) = std::env::var(ENV_ENGINE_DIR) {
        let path = PathBuf::from(&dir);
        return find_engine(&path)
            .ok_or_else(|| FtaSetupError::EngineNotFound { searched_in: path });
    }

    // Use embedded bytes (build.rs always embeds them; panics at build time if missing).
    if ENGINE_PATH.get().is_none() {
        let path = extract_embedded()?;
        let _ = ENGINE_PATH.set(path);
    }
    Ok(ENGINE_PATH.get().unwrap().clone())
}

/// Extract [`ENGINE_BYTES`] to `/tmp/argus_fta/` and return the engine path.
/// Caches across runs via a `.engine_version` file; re-extracts on binary update.
fn extract_embedded() -> Result<PathBuf, FtaSetupError> {
    let dir = std::env::temp_dir().join("argus_fta");
    let version_file = dir.join(".engine_version");
    let expected_version = ENGINE_BYTES.len().to_string();

    if dir.exists() {
        let cached = fs::read_to_string(&version_file).unwrap_or_default();
        if cached.trim() == expected_version {
            if let Some(engine) = find_engine(&dir) {
                #[cfg(feature = "diagnostics")]
                eprintln!("[fta] reusing cached engine at {}", engine.display());
                return Ok(engine);
            }
        }
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;

    // ENGINE_BYTES is always a zip (build.rs uses zip_dir).
    let cursor = Cursor::new(ENGINE_BYTES);
    let mut archive = zip::ZipArchive::new(cursor)
        .map_err(|e| FtaSetupError::InitFailed(format!("zip open: {e}")))?;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)
            .map_err(|e| FtaSetupError::InitFailed(format!("zip entry {i}: {e}")))?;
        let out_path = dir.join(entry.mangled_name());

        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
            continue;
        }

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }

        // Detect symlinks stored in the zip (mode 0o120000 or content heuristic).
        #[cfg(target_os = "linux")]
        {
            let mode_symlink = entry.unix_mode()
                .map(|m| (m & 0o170000) == 0o120000)
                .unwrap_or(false);

            let mut buf = Vec::with_capacity(entry.size() as usize);
            entry.read_to_end(&mut buf)
                .map_err(|e| FtaSetupError::InitFailed(format!("zip read: {e}")))?;

            let content_symlink = !mode_symlink
                && buf.len() < 256
                && !buf.contains(&0u8)
                && {
                    let s = std::str::from_utf8(&buf).unwrap_or("").trim();
                    !s.is_empty() && !s.contains('/') && !s.contains(' ')
                        && !s.contains('\n') && s.contains(".so")
                };

            if mode_symlink || content_symlink {
                let target = std::str::from_utf8(&buf)
                    .map_err(|e| FtaSetupError::InitFailed(format!("symlink utf8: {e}")))?
                    .trim_end_matches('\0').trim();
                let _ = fs::remove_file(&out_path);
                std::os::unix::fs::symlink(target, &out_path)
                    .map_err(|e| FtaSetupError::InitFailed(
                        format!("symlink {} -> {target}: {e}", out_path.display())
                    ))?;
                continue;
            }

            fs::write(&out_path, &buf)?;
            continue;
        }

        #[cfg(not(target_os = "linux"))]
        {
            let mut buf = Vec::with_capacity(entry.size() as usize);
            entry.read_to_end(&mut buf)
                .map_err(|e| FtaSetupError::InitFailed(format!("zip read: {e}")))?;
            fs::write(&out_path, &buf)?;
        }
    }

    #[cfg(target_os = "linux")]
    extend_ld_library_path(&dir);

    let engine = find_engine(&dir)
        .ok_or_else(|| FtaSetupError::EngineNotFound { searched_in: dir.clone() })?;

    fs::write(&version_file, &expected_version).ok();

    #[cfg(feature = "diagnostics")]
    eprintln!("[fta] extracted to {}", dir.display());

    Ok(engine)
}

/// Prepend `dir` to `LD_LIBRARY_PATH` so companion `.so` files are found.
#[cfg(target_os = "linux")]
fn extend_ld_library_path(dir: &Path) {
    let dir_str = dir.to_string_lossy();
    let current = std::env::var("LD_LIBRARY_PATH").unwrap_or_default();
    if current.split(':').any(|p| p == dir_str.as_ref()) {
        return;
    }
    let new_val = if current.is_empty() {
        dir_str.into_owned()
    } else {
        format!("{dir_str}:{current}")
    };
    // SAFETY: single-threaded — called from OnceLock init.
    unsafe { std::env::set_var("LD_LIBRARY_PATH", new_val) };
}

/// Pre-load all `.so` files in `dir` with RTLD_GLOBAL so companion libraries
/// are in the global symbol table before the engine is opened.
#[cfg(target_os = "linux")]
fn preload_companion_libs(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else { return };

    // Collect all candidate .so files upfront.
    let mut pending: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|path| {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            name != ENGINE_FILENAME && (name.ends_with(".so") || name.contains(".so."))
        })
        .collect();

    // Retry in passes so that libraries with inter-dependencies (e.g. the ICU
    // chain: icudata → icuuc → icui18n → icuio/icutu → icutest) are loaded in
    // the right order regardless of the filesystem iteration order.
    //
    // Each pass loads whatever it can; anything that still fails goes back into
    // `pending` for the next pass.  We stop when either all libs are loaded or
    // a full pass produces no new successes (genuinely unresolvable library).
    loop {
        let mut still_failing: Vec<PathBuf> = Vec::new();
        let mut any_loaded = false;

        for path in pending {
            match unsafe {
                libloading::os::unix::Library::open(
                    Some(&path),
                    libc::RTLD_LAZY | libc::RTLD_GLOBAL,
                )
            } {
                Ok(lib) => {
                    std::mem::forget(lib); // keep loaded for the process lifetime
                    any_loaded = true;
                    #[cfg(feature = "diagnostics")]
                    eprintln!("[fta] preloaded: {}", path.display());
                }
                Err(_) => {
                    still_failing.push(path);
                }
            }
        }

        if still_failing.is_empty() {
            break; // all done
        }
        if !any_loaded {
            // No progress this pass — the remaining libs are genuinely
            // unresolvable (missing system dependency).  Emit warnings and stop.
            #[cfg(feature = "diagnostics")]
            for path in &still_failing {
                if let Err(e) = unsafe {
                    libloading::os::unix::Library::open(
                        Some(path),
                        libc::RTLD_LAZY | libc::RTLD_GLOBAL,
                    )
                } {
                    eprintln!("[fta] warning: could not preload {}: {e}", path.display());
                }
            }
            break;
        }
        pending = still_failing;
    }
}

pub(crate) fn find_engine(dir: &Path) -> Option<PathBuf> {
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_engine(&path) {
                return Some(found);
            }
        } else if path.file_name().and_then(|n| n.to_str()) == Some(ENGINE_FILENAME) {
            return Some(path);
        }
    }
    None
}
