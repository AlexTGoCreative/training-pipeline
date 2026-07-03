//! FTA (File Type Analysis) engine integration
//!
//! Dynamically loads `oms_engine.dll` (Windows) or `oms_engine.so` (Linux)
//! and exposes initialize / process / deinitialize / getEngineProperties.
//!
//! The engine is held in a process-wide singleton (`FTA_ENGINE`). Use:
//! - [`init_fta`]         – load library and call `initialize`
//! - [`process_fta`]      – call `process` with a JSON task string
//! - [`get_engine_properties_fta`] – call `getEngineProperties`
//! - [`deinit_fta`]       – call `deinitialize` and drop the library
//!
//! JSON payload construction lives in [`super::builder`].
//! File-type detection and normalisation live in [`super::detection`].

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

#[cfg(feature = "diagnostics")]
use crate::diagnostics::logging::Logger;

#[cfg(feature = "diagnostics")]
const LOG: Logger = Logger::new("FTA");

use libloading::Library;

// ---------------------------------------------------------------------------
// C function-pointer type aliases
// The ABI used by oms_engine on all platforms is the default C calling
// convention ("C"), NOT the Windows system ("stdcall") convention.
// ---------------------------------------------------------------------------
type FnFreeString = unsafe extern "C" fn(*mut *const c_char) -> i32;
type FnInitialize = unsafe extern "C" fn(*const c_char, *mut *const c_char) -> i32;
type FnDeinitialize = unsafe extern "C" fn(*mut *const c_char) -> i32;
type FnProcess = unsafe extern "C" fn(*const c_char, *mut *const c_char) -> i32;
type FnGetEngineProperties = unsafe extern "C" fn(*mut *const c_char) -> i32;

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------
#[derive(Debug)]
pub enum FtaError {
    /// The shared library could not be loaded (`libloading` error)
    Load(libloading::Error),
    /// A required symbol was not found in the library
    Symbol(String),
    /// The C string conversion failed (embedded NUL byte)
    NulByte(std::ffi::NulError),
    /// The engine returned a non-zero status code
    Engine { code: i32, detail: String },
    /// An IO error (e.g. canonicalizing the engine path failed)
    Io(std::io::Error),
    /// The engine is not yet initialised (call [`init_fta`] first)
    NotInitialised,
    /// The engine is already initialised
    AlreadyInitialised,
}

impl std::fmt::Display for FtaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FtaError::Load(e) => write!(f, "FTA: failed to load library: {e}"),
            FtaError::Symbol(s) => write!(f, "FTA: symbol '{s}' not found"),
            FtaError::NulByte(e) => write!(f, "FTA: NUL byte in string: {e}"),
            FtaError::Engine { code, detail } => {
                write!(f, "FTA: engine returned code {code}: {detail}")
            }
            FtaError::Io(e) => write!(f, "FTA: IO error: {e}"),
            FtaError::NotInitialised => write!(f, "FTA: engine not initialised"),
            FtaError::AlreadyInitialised => write!(f, "FTA: engine already initialised"),
        }
    }
}

impl std::error::Error for FtaError {}

impl From<libloading::Error> for FtaError {
    fn from(e: libloading::Error) -> Self {
        FtaError::Load(e)
    }
}

impl From<std::ffi::NulError> for FtaError {
    fn from(e: std::ffi::NulError) -> Self {
        FtaError::NulByte(e)
    }
}

// ---------------------------------------------------------------------------
// FtaEngine – owns the library and the resolved function pointers
// ---------------------------------------------------------------------------

/// Holds the loaded FTA engine library and its resolved entry points.
///
/// # Safety
/// Raw function pointers stored here remain valid for the lifetime of
/// `_library`. Dropping `FtaEngine` unloads the library, invalidating them.
/// Never copy the fn pointers out of this struct.
pub struct FtaEngine {
    // `Library` must outlive the fn pointers; keep it first so it drops last.
    _library: Library,
    free_string_fn: FnFreeString,
    initialize_fn: FnInitialize,
    deinitialize_fn: FnDeinitialize,
    process_fn: FnProcess,
    get_engine_properties_fn: FnGetEngineProperties,
}

// `Library` and raw fn pointers are both Send + Sync on all platforms
// supported by libloading, so we can put FtaEngine in a global Mutex.
// SAFETY: fn pointers are plain integer addresses; no thread-local state.
unsafe impl Send for FtaEngine {}
unsafe impl Sync for FtaEngine {}

// ---------------------------------------------------------------------------
// Helpers for reading engine output strings
// ---------------------------------------------------------------------------

/// RAII guard that calls `freeString` when dropped.
struct EngineString {
    ptr: *const c_char,
    free_fn: FnFreeString,
}

impl EngineString {
    /// Convert the inner pointer to a UTF-8 `String`, replacing invalid sequences.
    fn to_string_lossy(&self) -> String {
        if self.ptr.is_null() {
            return String::new();
        }
        unsafe { CStr::from_ptr(self.ptr).to_string_lossy().into_owned() }
    }
}

impl Drop for EngineString {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // freeString takes `char const**`; pass address of the pointer field
            unsafe { (self.free_fn)(&mut self.ptr as *mut *const c_char) };
        }
    }
}

// ---------------------------------------------------------------------------
// FtaEngine implementation
// ---------------------------------------------------------------------------

impl FtaEngine {
    /// Load the shared library and resolve all required symbols.
    ///
    /// On Windows, `LOAD_WITH_ALTERED_SEARCH_PATH` is used so that the
    /// engine DLL can locate its own side-by-side dependencies without
    /// requiring a `SetDllDirectory` call.
    fn load(engine_path: &Path) -> Result<Self, FtaError> {
        let library = Self::load_library(engine_path)?;

        // Resolve symbols and copy the fn-pointer value out of each Symbol.
        // The Symbol borrows `library`, but the fn pointer is just an address;
        // it remains valid as long as `_library` is alive inside this struct.
        let free_string_fn: FnFreeString = unsafe {
            let sym: libloading::Symbol<FnFreeString> = library
                .get(b"freeString\0")
                .map_err(|_| FtaError::Symbol("freeString".into()))?;
            *sym
        };
        let initialize_fn: FnInitialize = unsafe {
            let sym: libloading::Symbol<FnInitialize> = library
                .get(b"initialize\0")
                .map_err(|_| FtaError::Symbol("initialize".into()))?;
            *sym
        };
        let deinitialize_fn: FnDeinitialize = unsafe {
            let sym: libloading::Symbol<FnDeinitialize> = library
                .get(b"deinitialize\0")
                .map_err(|_| FtaError::Symbol("deinitialize".into()))?;
            *sym
        };
        let process_fn: FnProcess = unsafe {
            let sym: libloading::Symbol<FnProcess> = library
                .get(b"process\0")
                .map_err(|_| FtaError::Symbol("process".into()))?;
            *sym
        };
        let get_engine_properties_fn: FnGetEngineProperties = unsafe {
            let sym: libloading::Symbol<FnGetEngineProperties> = library
                .get(b"getEngineProperties\0")
                .map_err(|_| FtaError::Symbol("getEngineProperties".into()))?;
            *sym
        };

        Ok(FtaEngine {
            _library: library,
            free_string_fn,
            initialize_fn,
            deinitialize_fn,
            process_fn,
            get_engine_properties_fn,
        })
    }

    /// Platform-specific library loading.
    ///
    /// Windows: use `LOAD_WITH_ALTERED_SEARCH_PATH` so the OS searches for
    /// the engine's peer DLLs relative to `engine_path` rather than the
    /// process working directory.
    ///
    /// Unix: use the standard `dlopen`; add the engine directory to
    /// `LD_LIBRARY_PATH` before starting the process if needed.
    fn load_library(engine_path: &Path) -> Result<Library, FtaError> {
        #[cfg(target_os = "windows")]
        {
            use libloading::os::windows::{
                Library as WinLibrary,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
                LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
            };
            // LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR requires an *absolute* path so
            // Windows knows which directory to add to the DLL search chain for
            // the engine's sibling dependencies.  Canonicalize converts any
            // relative path to absolute before we hand it to LoadLibraryExW.
            let abs = engine_path
                .canonicalize()
                .map_err(FtaError::Io)?;
            let flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS;
            let lib = unsafe { WinLibrary::load_with_flags(&abs, flags) }
                .map_err(FtaError::Load)?;
            Ok(lib.into())
        }

        #[cfg(target_os = "linux")]
        {
            unsafe { Library::new(engine_path) }.map_err(FtaError::Load)
        }
    }

    // ------------------------------------------------------------------
    // Low-level wrappers around each engine API call
    // ------------------------------------------------------------------

    fn call_initialize(&self, input_json: &str) -> Result<(), FtaError> {
        let input = CString::new(input_json)?;
        let mut output: *const c_char = std::ptr::null();

        let rc = unsafe { (self.initialize_fn)(input.as_ptr(), &mut output) };

        let guard = EngineString {
            ptr: output,
            free_fn: self.free_string_fn,
        };

        if rc != 0 {
            return Err(FtaError::Engine {
                code: rc,
                detail: guard.to_string_lossy(),
            });
        }
        Ok(())
    }

    fn call_deinitialize(&self) -> Result<(), FtaError> {
        let mut output: *const c_char = std::ptr::null();

        let rc = unsafe { (self.deinitialize_fn)(&mut output) };

        let guard = EngineString {
            ptr: output,
            free_fn: self.free_string_fn,
        };

        if rc != 0 {
            return Err(FtaError::Engine {
                code: rc,
                detail: guard.to_string_lossy(),
            });
        }
        Ok(())
    }

    fn call_process(&self, task_json: &str) -> Result<String, FtaError> {
        let task = CString::new(task_json)?;
        let mut result: *const c_char = std::ptr::null();

        let rc = unsafe { (self.process_fn)(task.as_ptr(), &mut result) };

        let guard = EngineString {
            ptr: result,
            free_fn: self.free_string_fn,
        };

        if rc != 0 {
            return Err(FtaError::Engine {
                code: rc,
                detail: guard.to_string_lossy(),
            });
        }
        Ok(guard.to_string_lossy())
    }

    fn call_get_engine_properties(&self) -> Result<String, FtaError> {
        let mut output: *const c_char = std::ptr::null();

        let rc = unsafe { (self.get_engine_properties_fn)(&mut output) };

        let guard = EngineString {
            ptr: output,
            free_fn: self.free_string_fn,
        };

        if rc != 0 {
            return Err(FtaError::Engine {
                code: rc,
                detail: guard.to_string_lossy(),
            });
        }
        Ok(guard.to_string_lossy())
    }
}

// ---------------------------------------------------------------------------
// Process-wide singleton
// ---------------------------------------------------------------------------

static FTA_ENGINE: OnceLock<Mutex<Option<FtaEngine>>> = OnceLock::new();

fn engine_cell() -> &'static Mutex<Option<FtaEngine>> {
    FTA_ENGINE.get_or_init(|| Mutex::new(None))
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Initialise the FTA engine.
///
/// Loads the shared library from `engine_path` and calls `initialize` with
/// the supplied JSON configuration.
///
/// # Arguments
/// * `engine_path`  – path to `oms_engine.dll` / `oms_engine.so`
/// * `init_json`    – JSON object with at least `version`, `core_info`, and
///                    `temp_dir` fields (see documentation)
///
/// # Errors
/// Returns [`FtaError::AlreadyInitialised`] if called a second time without
/// an intervening [`deinit_fta`].
pub fn init_fta(engine_path: &str, init_json: &str) -> Result<(), FtaError> {
    let mut guard = engine_cell().lock().unwrap();
    if guard.is_some() {
        return Err(FtaError::AlreadyInitialised);
    }

    let start = Instant::now();
    let engine = FtaEngine::load(Path::new(engine_path))?;
    let load_us = start.elapsed().as_micros();

    let init_start = Instant::now();
    engine.call_initialize(init_json)?;
    let init_us = init_start.elapsed().as_micros();

    #[cfg(feature = "diagnostics")]
    LOG.info(&format!(
        "FTA engine initialised, LoadMs='{:.3}', InitMs='{:.3}', TotalMs='{:.3}'",
        load_us as f64 / 1000.0,
        init_us as f64 / 1000.0,
        start.elapsed().as_micros() as f64 / 1000.0,
    ));

    *guard = Some(engine);
    Ok(())
}

/// Call `process` on the loaded engine with a JSON task string.
///
/// Returns the raw JSON result string produced by the engine.
///
/// # Errors
/// Returns [`FtaError::NotInitialised`] if [`init_fta`] has not been called.
pub fn process_fta(task_json: &str) -> Result<String, FtaError> {
    let guard = engine_cell().lock().unwrap();
    match guard.as_ref() {
        None => Err(FtaError::NotInitialised),
        Some(engine) => engine.call_process(task_json),
    }
}

/// Call `getEngineProperties` and return the raw JSON string.
///
/// # Errors
/// Returns [`FtaError::NotInitialised`] if [`init_fta`] has not been called.
pub fn get_engine_properties_fta() -> Result<String, FtaError> {
    let guard = engine_cell().lock().unwrap();
    match guard.as_ref() {
        None => Err(FtaError::NotInitialised),
        Some(engine) => engine.call_get_engine_properties(),
    }
}

/// Deinitialise the FTA engine.
///
/// Deinitialise the FTA engine.
///
/// Calls `deinitialize` on the loaded engine as per the SDK specification.
///
/// **Note on `dlclose`:** The library handle is intentionally leaked after
/// `deinitialize` returns (no `dlclose`). On Linux, calling `dlclose` on
/// `oms_engine.so` triggers a second round of C++ static destructors that
/// can crash when the bundled OpenSSL/ICU companions were only partially
/// loaded. The OS reclaims all mapped pages on process exit anyway.
///
/// After this call, [`init_fta`] may be called again.
///
/// # Errors
/// Returns [`FtaError::NotInitialised`] if the engine was never initialised.
pub fn deinit_fta() -> Result<(), FtaError> {
    let mut guard = engine_cell().lock().unwrap();
    let engine = match guard.take() {
        None => return Err(FtaError::NotInitialised),
        Some(e) => e,
    };

    let start = Instant::now();
    let result = engine.call_deinitialize();

    // Leak the library handle — skip dlclose to avoid a second destructor
    // pass that crashes on Linux when bundled libssl.so.3 is partially loaded.
    std::mem::forget(engine);

    result?;

    #[cfg(feature = "diagnostics")]
    LOG.info(&format!(
        "FTA engine deinitialised, DeinitMs='{:.3}'",
        start.elapsed().as_micros() as f64 / 1000.0,
    ));

    Ok(())
}

/// Returns `true` if the FTA engine has been initialised and is ready to process files.
///
/// Use this to gate FTA calls without assuming the engine is always available.
pub fn is_fta_initialised() -> bool {
    engine_cell().lock().unwrap().is_some()
}
