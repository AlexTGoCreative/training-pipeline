//! Logging module with file output and C callback support
//!
//! Provides a [`Logger`] struct scoped to a source module (e.g., `"EXTRACTOR"`, `"FEATURES"`).
//! Each module creates its own `Logger` constant, and all log messages are automatically
//! tagged with the source — no manual tagging required.
//!
//! Log messages are written to:
//! 1. A log file (configurable via [`set_log_file`])
//! 2. A C callback (if registered via [`set_log_callback`])
//!
//! Both outputs use structured `Key='Value'` format matching the parser's
//! logging conventions. The log file includes timestamps and source tags.

#[cfg(feature = "diagnostics")]
use std::ffi::CString;
#[cfg(feature = "diagnostics")]
use std::fs::{File, OpenOptions};
#[cfg(feature = "diagnostics")]
use std::io::Write;
use std::os::raw::c_char;
#[cfg(feature = "diagnostics")]
use std::sync::Mutex;
#[cfg(feature = "diagnostics")]
use std::time::SystemTime;

// ============================================================================
// Log levels
// ============================================================================

/// Log levels for the callback and file output
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Debug = 1,
    Info = 2,
    Error = 4,
}

impl LogLevel {
    /// Returns the level as a fixed-width string for log formatting
    #[cfg(feature = "diagnostics")]
    fn as_str(self) -> &'static str {
        match self {
            LogLevel::Debug => "debug  ",
            LogLevel::Info  => "info   ",
            LogLevel::Error => "error  ",
        }
    }
}

// ============================================================================
// C callback type
// ============================================================================

/// C-compatible log callback function pointer type
///
/// # Parameters
/// - `level`: Log level (1=Debug, 2=Info, 4=Error)
/// - `message`: Null-terminated UTF-8 log message (valid only during the call)
pub type LogCallbackFn = unsafe extern "C" fn(level: i32, message: *const c_char);

/// Global log callback storage (thread-safe)
#[cfg(feature = "diagnostics")]
static LOG_CALLBACK: Mutex<Option<LogCallbackFn>> = Mutex::new(None);

/// Global log file storage (thread-safe)
#[cfg(feature = "diagnostics")]
static LOG_FILE: Mutex<Option<File>> = Mutex::new(None);

// ============================================================================
// Logger — scoped logging by source module
// ============================================================================

/// A logger scoped to a source module (e.g., `"EXTRACTOR"`, `"FEATURES"`).
///
/// The source tag appears in file output for log routing and filtering:
/// ```text
/// [2026-02-13 14:45:05.171] [info    |EXTRACTOR ] message here
/// [2026-02-13 14:45:06.200] [debug   |FEATURES  ] feature extraction completed
/// ```
///
/// Create as a `const` at module level for zero-cost reuse:
/// ```rust,ignore
/// use argus_fe::diagnostics::logging::Logger;
/// const LOG: Logger = Logger::new("EXTRACTOR");
/// LOG.info("something happened");
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Logger {
    #[allow(dead_code)]
    source: &'static str,
}

impl Logger {
    /// Create a new logger for the given source module.
    pub const fn new(source: &'static str) -> Self {
        Self { source }
    }

    /// Log at Debug level (per-component profiling, stage timings)
    #[inline(always)]
    pub fn debug(&self, _message: &str) {
        #[cfg(feature = "diagnostics")]
        log_message(LogLevel::Debug, self.source, _message);
    }

    /// Log at Info level (extraction start/completion, high-level events)
    #[inline(always)]
    pub fn info(&self, _message: &str) {
        #[cfg(feature = "diagnostics")]
        log_message(LogLevel::Info, self.source, _message);
    }

    /// Log at Error level (failures, critical issues)
    #[inline(always)]
    pub fn error(&self, _message: &str) {
        #[cfg(feature = "diagnostics")]
        log_message(LogLevel::Error, self.source, _message);
    }
}

// ============================================================================
// Configuration
// ============================================================================

/// Set the log callback function
///
/// Pass `None` (or null from C) to clear the callback.
/// When set, all log messages during extraction will be forwarded to this callback.
pub fn set_log_callback(_callback: Option<LogCallbackFn>) {
    #[cfg(feature = "diagnostics")]
    {
        let mut guard = LOG_CALLBACK.lock().unwrap_or_else(|e| e.into_inner());
        *guard = _callback;
    }
}

/// Set the log file path
///
/// Opens (or creates) the file in append mode. All log messages will be
/// written to this file with timestamps in extractor format.
/// Pass an empty string or call `close_log_file()` to stop file logging.
///
/// Returns `Ok(())` on success, `Err` if the file cannot be opened.
pub fn set_log_file(_path: &str) -> std::io::Result<()> {
    #[cfg(feature = "diagnostics")]
    {
        // Auto-create parent directories if they don't exist
        if let Some(parent) = std::path::Path::new(_path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(_path)?;

        let mut guard = LOG_FILE.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(file);
    }
    Ok(())
}

/// Close the log file (stop file logging)
pub fn close_log_file() {
    #[cfg(feature = "diagnostics")]
    {
        let mut guard = LOG_FILE.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }
}

// ============================================================================
// Core logging
// ============================================================================

/// Send a log message to the file and/or callback
#[cfg(feature = "diagnostics")]
pub fn log_message(level: LogLevel, source: &str, message: &str) {
    // Write to log file (with timestamp and source tag)
    {
        let mut guard = LOG_FILE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut file) = *guard {
            let timestamp = format_timestamp();
            let _ = writeln!(
                file,
                "[{}] [{} |{:<10}] {}",
                timestamp,
                level.as_str(),
                source,
                message
            );
            let _ = file.flush();
        }
    }

    // Send to callback (without timestamp/source — caller adds its own)
    {
        let guard = LOG_CALLBACK.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(callback) = *guard {
            if let Ok(c_msg) = CString::new(message) {
                unsafe { callback(level as i32, c_msg.as_ptr()); }
            }
        }
    }
}

// ============================================================================
// Timestamp formatting (no external dependencies)
// ============================================================================

/// Format current time as `YYYY-MM-DD HH:MM:SS.mmm` (UTC)
#[cfg(feature = "diagnostics")]
fn format_timestamp() -> String {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();

    let total_secs = now.as_secs();
    let millis = now.subsec_millis();

    let time_secs = total_secs % 86400;
    let hours = time_secs / 3600;
    let minutes = (time_secs % 3600) / 60;
    let seconds = time_secs % 60;

    let days = (total_secs / 86400) as i64;
    let (year, month, day) = civil_from_days(days);

    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
        year, month, day, hours, minutes, seconds, millis
    )
}

/// Convert days since Unix epoch to (year, month, day).
/// Algorithm from Howard Hinnant's date algorithms.
/// <http://howardhinnant.github.io/date_algorithms.html#civil_from_days>
#[cfg(feature = "diagnostics")]
fn civil_from_days(mut days: i64) -> (i32, u32, u32) {
    days += 719468;
    let era = if days >= 0 { days } else { days - 146096 } / 146097;
    let doe = (days - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m, d)
}
