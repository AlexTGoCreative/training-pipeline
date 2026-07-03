//! C API for feature extraction
//!
//! Provides a C-compatible interface for extracting ML features from files.
//! Designed to be called from C++ or other languages via FFI.

use std::ffi::CStr;
use std::os::raw::c_char;
use std::panic::catch_unwind;
use std::ptr;
use std::slice;

use argus_parser::parse::parser::{parse, FileType};
use argus_parser::extraction_config::ExtractionConfig;
use argus_parser::parse::init::deinit_parser;
use crate::extractor::{FeatureVector, extract_features, extract_for_file};
use crate::diagnostics::logging::{LogCallbackFn, set_log_callback, set_log_file, close_log_file};

// ============================================================================
// FILE TYPE ENUM
// ============================================================================

/// File type for feature extraction
///
/// Passed to `argus_extractor_extract_for_type` and
/// `argus_extractor_extract_with_config_for_type` to select which parser to use.
///
/// # Values
/// * `ARGUS_FILE_TYPE_PE  = 0` — Windows Portable Executable
/// * `ARGUS_FILE_TYPE_PDF = 3` — PDF document
///
/// Note: values 1 (ELF), 2 (Mach-O), 4 (OOXML), and 5 (Image) are no longer
/// supported. Passing those values will return NULL from extraction functions.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgusFileType {
    PE  = 0,
    PDF = 3,
}

impl ArgusFileType {
    /// Convert the C integer value to a `FileType` understood by the parser.
    fn to_parser_file_type(self) -> FileType {
        match self {
            ArgusFileType::PE  => FileType::PE,
            ArgusFileType::PDF => FileType::PDF,
        }
    }

    /// Decode a raw `i32` coming from C.
    /// Returns `None` for unsupported file type values.
    fn from_i32(v: i32) -> Option<Self> {
        match v {
            0 => Some(ArgusFileType::PE),
            3 => Some(ArgusFileType::PDF),
            _ => None,
        }
    }
}

// ============================================================================
// OPAQUE HANDLE TYPE
// ============================================================================

/// Opaque handle to a FeatureVector
///
/// This type is opaque to C/C++ code and can only be manipulated through
/// the provided C API functions.
pub struct ArgusFeatureVector {
    inner: FeatureVector,
}

// ============================================================================
// INITIALIZATION & CLEANUP
// ============================================================================

/// Initialize the feature extraction system.
///
/// Must be called once before using any other feature extraction functions.
/// Suppresses LIEF parser logging and prepares the extraction subsystem.
///
/// # Returns
/// * 0 on success
/// * -1 on error
#[unsafe(no_mangle)]
pub extern "C" fn argus_extractor_init() -> i32 {
    let result = catch_unwind(|| {
        lief::logging::disable();
        Some(())
    });

    match result {
        Ok(Some(_)) => 0,
        _ => -1,
    }
}

/// Cleanup the feature extraction system
///
/// Should be called when done with feature extraction to free any global resources.
/// Clears cached YARA rules and other parser resources.
#[unsafe(no_mangle)]
pub extern "C" fn argus_extractor_deinit() {
    let _ = catch_unwind(|| {
        deinit_parser();
    });
}

/// Initialize the extractor (legacy overload retained for ABI compatibility).
///
/// `rules_dir` is accepted but ignored — YARA support has been removed.
/// Equivalent to calling `argus_extractor_init()`.
///
/// # Arguments
/// * `rules_dir` - Ignored (previously: path to YARA `.dat` rule files)
///
/// # Returns
/// * 0 on success
/// * -1 on error
///
/// # Safety
/// * `rules_dir` must be NULL or a valid null-terminated C string
#[unsafe(no_mangle)]
pub unsafe extern "C" fn argus_extractor_init_with_rules(rules_dir: *const c_char) -> i32 {
    let _ = rules_dir;
    let result = catch_unwind(|| {
        lief::logging::disable();
        deinit_parser();
        Some(0i32)
    });
    match result {
        Ok(Some(code)) => code,
        _ => -1,
    }
}

// ============================================================================
// LOGGING CONFIGURATION
// ============================================================================

/// Set the log file path for both extractor and parser
///
/// Configures logging to write to the specified file. Both the extractor's logs
/// (tagged with [EXTRACTOR]) and the parser's logs (tagged with [PARSER]) will
/// be written to the same file, interleaved by timestamp.
///
/// The file is opened in append mode and will be created if it doesn't exist.
/// Parent directories are created automatically.
///
/// # Arguments
/// * `path` - Null-terminated path to the log file
///
/// # Returns
/// * `true` on success
/// * `false` if path is NULL or the file cannot be opened
///
/// # Example
/// ```c
/// argus_extractor_set_log_file("extraction.log");
/// ```
///
/// # Safety
/// * `path` must be a valid null-terminated C string
#[unsafe(no_mangle)]
pub unsafe extern "C" fn argus_extractor_set_log_file(path: *const c_char) -> bool {
    if path.is_null() {
        return false;
    }

    let result = catch_unwind(|| {
        let c_str = unsafe { CStr::from_ptr(path) };
        let path_str = c_str.to_str().ok()?;

        // Set log file for extractor
        set_log_file(path_str).ok()?;

        // Set log file for parser to the SAME file
        argus_parser::diagnostics::logging::set_log_file(path_str).ok()?;

        Some(true)
    });

    result.unwrap_or(Some(false)).unwrap_or(false)
}

/// Close the log file for both extractor and parser
///
/// Stops logging to file for both the extractor and parser.
/// Log callbacks (if set) will continue to work.
#[unsafe(no_mangle)]
pub extern "C" fn argus_extractor_close_log_file() {
    let _ = catch_unwind(|| {
        close_log_file();
        argus_parser::diagnostics::logging::close_log_file();
    });
}

/// Set the log callback function for both extractor and parser
///
/// When set, all log messages from both the extractor and parser will be
/// forwarded to this callback function. The callback receives the log level
/// and message text.
///
/// Pass NULL to clear the callback.
///
/// # Arguments
/// * `callback` - Function pointer to log handler, or NULL to clear
///
/// # Example
/// ```c
/// void my_log_handler(int level, const char* message) {
///     printf("[%d] %s\n", level, message);
/// }
///
/// argus_extractor_set_log_callback(my_log_handler);
/// ```
///
/// # Safety
/// * If not NULL, `callback` must be a valid function pointer
/// * The message pointer passed to the callback is only valid during the call
#[unsafe(no_mangle)]
pub unsafe extern "C" fn argus_extractor_set_log_callback(
    callback: Option<LogCallbackFn>
) {
    let _ = catch_unwind(|| {
        set_log_callback(callback);
        argus_parser::diagnostics::logging::set_log_callback(callback);
    });
}

// ============================================================================
// FEATURE EXTRACTION
// ============================================================================

/// Extract features from a file for a specific file type using the default config.
///
/// Selects the appropriate default extraction config for the file type automatically.
/// For custom configs, use `argus_extractor_extract_with_config`.
///
/// The returned handle must be freed using `argus_extractor_free_features`.
///
/// # Arguments
/// * `path`      - Null-terminated path to the file to analyze
/// * `file_type` - File type: `ARGUS_FILE_TYPE_PE` (0), `ARGUS_FILE_TYPE_ELF` (1),
///                 `ARGUS_FILE_TYPE_MACHO` (2), `ARGUS_FILE_TYPE_PDF` (3),
///                 or `ARGUS_FILE_TYPE_OOXML` (4)
///
/// # Returns
/// * Pointer to `ArgusFeatureVector` handle on success
/// * NULL on error (invalid path, parse error, or internal panic)
///
/// # Safety
/// * `path` must be a valid null-terminated C string
/// * The returned pointer must be freed using `argus_extractor_free_features`
#[unsafe(no_mangle)]
pub unsafe extern "C" fn argus_extractor_extract_for_type(
    path: *const c_char,
    file_type: i32,
) -> *mut ArgusFeatureVector {
    if path.is_null() {
        return ptr::null_mut();
    }

    let result = catch_unwind(|| {
        let path_str = unsafe { CStr::from_ptr(path) }.to_str().ok()?;
        let ft = ArgusFileType::from_i32(file_type)?.to_parser_file_type();
        let features = extract_for_file(path_str, ft)?;
        Some(Box::into_raw(Box::new(ArgusFeatureVector { inner: features })))
    });

    match result {
        Ok(Some(ptr)) => ptr,
        _ => ptr::null_mut(),
    }
}

/// Extract features from a file for a specific file type with a custom extraction config.
///
/// For special use cases where the default config is insufficient.
/// Falls back to the default config for the file type when `config` is NULL or empty.
///
/// The returned handle must be freed using `argus_extractor_free_features`.
///
/// # Arguments
/// * `path`      - Null-terminated path to the file to analyze
/// * `file_type` - File type: `ARGUS_FILE_TYPE_PE` (0) … `ARGUS_FILE_TYPE_OOXML` (4)
/// * `config`    - Null-terminated extraction config string, or NULL for default
///                 (e.g., `"structure:temp:5000,byte_features,slice:1024:1024:1024"`)
///
/// # Returns
/// * Pointer to `ArgusFeatureVector` handle on success
/// * NULL on error (invalid path, parse error, or internal panic)
///
/// # Safety
/// * `path` must be a valid null-terminated C string
/// * `config` must be a valid null-terminated C string or NULL
/// * The returned pointer must be freed using `argus_extractor_free_features`
#[unsafe(no_mangle)]
pub unsafe extern "C" fn argus_extractor_extract_with_config(
    path: *const c_char,
    file_type: i32,
    config: *const c_char,
) -> *mut ArgusFeatureVector {
    if path.is_null() {
        return ptr::null_mut();
    }

    let result = catch_unwind(|| {
        let path_str = unsafe { CStr::from_ptr(path) }.to_str().ok()?;
        let ft = ArgusFileType::from_i32(file_type)?.to_parser_file_type();
        let config_str = if config.is_null() {
            ""
        } else {
            unsafe { CStr::from_ptr(config) }.to_str().ok()?
        };
        let base = if config_str.is_empty() { crate::extractor::default_config_for(ft) } else { config_str };
        let extraction_config = ExtractionConfig::from_string(base);
        let parse_result = parse(path_str, ft, Some(extraction_config)).ok()?;
        if parse_result.common_data.parse_success != Some(true) { return None; }
        let features = extract_features(&parse_result);
        Some(Box::into_raw(Box::new(ArgusFeatureVector { inner: features })))
    });

    match result {
        Ok(Some(ptr)) => ptr,
        _ => ptr::null_mut(),
    }
}

/// Free a FeatureVector handle
///
/// Frees the memory associated with a FeatureVector returned by argus_extractor_extract.
///
/// # Arguments
/// * `handle` - Pointer to ArgusFeatureVector returned by argus_extractor_extract
///
/// # Safety
/// * `handle` must be a valid pointer returned by argus_extractor_extract
/// * After calling this function, `handle` is invalid and must not be used
/// * Calling this function multiple times with the same handle is undefined behavior
#[unsafe(no_mangle)]
pub unsafe extern "C" fn argus_extractor_free_features(handle: *mut ArgusFeatureVector) {
    if !handle.is_null() {
        let _ = catch_unwind(|| {
            unsafe {
                drop(Box::from_raw(handle));
            }
        });
    }
}

// ============================================================================
// FEATURE ACCESS
// ============================================================================

/// Get the number of features in a FeatureVector
///
/// # Arguments
/// * `handle` - Valid ArgusFeatureVector pointer
///
/// # Returns
/// * Number of features, or 0 if handle is NULL
#[unsafe(no_mangle)]
pub unsafe extern "C" fn argus_extractor_get_feature_count(handle: *const ArgusFeatureVector) -> usize {
    if handle.is_null() {
        return 0;
    }

    let result = catch_unwind(|| {
        let features = unsafe { &(*handle).inner };
        features.len()
    });

    result.unwrap_or(0)
}

/// Get a pointer to the feature values array
///
/// Returns a pointer to the internal f64 array containing feature values.
/// The array has length returned by argus_extractor_get_feature_count.
/// The pointer is valid until the FeatureVector is freed.
///
/// # Arguments
/// * `handle` - Valid ArgusFeatureVector pointer
///
/// # Returns
/// * Pointer to f64 array, or NULL if handle is NULL
///
/// # Safety
/// * The returned pointer is valid only as long as `handle` is valid
/// * Do not modify or free the returned pointer
/// * The array length is given by argus_extractor_get_feature_count
#[unsafe(no_mangle)]
pub unsafe extern "C" fn argus_extractor_get_values(handle: *const ArgusFeatureVector) -> *const f64 {
    if handle.is_null() {
        return ptr::null();
    }

    let result = catch_unwind(|| {
        let features = unsafe { &(*handle).inner };
        features.values().as_ptr()
    });

    result.unwrap_or(ptr::null())
}

/// Get the name of a specific feature
///
/// Returns the name of the feature at the given index as a null-terminated string.
/// The returned string is valid until the FeatureVector is freed.
/// The caller should NOT free the returned string.
///
/// # Arguments
/// * `handle` - Valid ArgusFeatureVector pointer
/// * `index` - Feature index (0 to count-1)
///
/// # Returns
/// * Pointer to null-terminated feature name string
/// * NULL if handle is NULL or index is out of bounds
///
/// # Safety
/// * The returned pointer is valid only as long as `handle` is valid
/// * Do not free the returned pointer
#[unsafe(no_mangle)]
pub unsafe extern "C" fn argus_extractor_get_feature_name(
    handle: *const ArgusFeatureVector,
    index: usize
) -> *const c_char {
    if handle.is_null() {
        return ptr::null();
    }

    let result = catch_unwind(|| {
        let features = unsafe { &(*handle).inner };
        let name = features.feature_name(index)?;
        Some(name.as_ptr() as *const c_char)
    });

    match result {
        Ok(Some(ptr)) => ptr,
        _ => ptr::null(),
    }
}

/// Copy all feature values into a user-provided buffer
///
/// Copies feature values into the provided buffer. The buffer must be
/// large enough to hold all features (size = feature_count * sizeof(f64)).
///
/// # Arguments
/// * `handle` - Valid ArgusFeatureVector pointer
/// * `buffer` - Pointer to buffer to receive feature values
/// * `buffer_size` - Size of buffer in number of f64 elements
///
/// # Returns
/// * Number of features copied
/// * 0 if handle is NULL, buffer is NULL, or buffer is too small
///
/// # Safety
/// * `buffer` must point to valid memory of at least `buffer_size * sizeof(f64)` bytes
#[unsafe(no_mangle)]
pub unsafe extern "C" fn argus_extractor_copy_values(
    handle: *const ArgusFeatureVector,
    buffer: *mut f64,
    buffer_size: usize
) -> usize {
    if handle.is_null() || buffer.is_null() {
        return 0;
    }

    let result = catch_unwind(|| {
        let features = unsafe { &(*handle).inner };
        let values = features.values();

        if buffer_size < values.len() {
            return 0;
        }

        let dest = unsafe { slice::from_raw_parts_mut(buffer, values.len()) };
        dest.copy_from_slice(values);

        values.len()
    });

    result.unwrap_or(0)
}

/// Copy a feature name into a user-provided buffer
///
/// Copies the null-terminated feature name string into the provided buffer.
///
/// # Arguments
/// * `handle` - Valid ArgusFeatureVector pointer
/// * `index` - Feature index (0 to count-1)
/// * `buffer` - Pointer to buffer to receive the name
/// * `buffer_size` - Size of buffer in bytes
///
/// # Returns
/// * Number of bytes written (including null terminator)
/// * 0 if handle is NULL, buffer is NULL, index out of bounds, or buffer too small
///
/// # Safety
/// * `buffer` must point to valid memory of at least `buffer_size` bytes
#[unsafe(no_mangle)]
pub unsafe extern "C" fn argus_extractor_copy_feature_name(
    handle: *const ArgusFeatureVector,
    index: usize,
    buffer: *mut c_char,
    buffer_size: usize
) -> usize {
    if handle.is_null() || buffer.is_null() || buffer_size == 0 {
        return 0;
    }

    let result = catch_unwind(|| {
        let features = unsafe { &(*handle).inner };
        let name = features.feature_name(index)?;

        // Check if buffer is large enough (name + null terminator)
        if buffer_size < name.len() + 1 {
            return Some(0);
        }

        // Copy the name
        let dest = unsafe { slice::from_raw_parts_mut(buffer as *mut u8, buffer_size) };
        dest[..name.len()].copy_from_slice(name.as_bytes());
        dest[name.len()] = 0; // Null terminator

        Some(name.len() + 1)
    });

    match result {
        Ok(Some(len)) => len,
        _ => 0,
    }
}