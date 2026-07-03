//! Profiling module for measuring parse performance
//!
//! Tracks execution time for each component extraction and overall parsing.
//! Profiling data is:
//! 1. Available programmatically via [`ProfilingData`] on [`ParseResult`]
//! 2. Logged as a compact Timings dict (ms) on the completion line
//!
//! Log messages use structured Key='Value' format matching the extractor's
//! logging conventions, with a Timings JSON object in the completion log.


use std::time::Instant;
#[cfg(feature = "diagnostics")]
use super::logging::Logger;

/// Logger for all profiling/parsing messages
#[cfg(feature = "diagnostics")]
const LOG: Logger = Logger::new("PARSER");

/// Timing information for a single component extraction
#[derive(Debug, Clone)]
pub struct ComponentTiming {
    /// Component name (e.g., "dos_header", "imports")
    pub name: &'static str,
    /// Duration in microseconds
    pub duration_us: u64,
}

/// Profiling data collected during the entire parse operation.
///
/// Not included in the JSON output (`#[serde(skip_serializing)]` on `ParseResult`).
/// Access programmatically via `result.profiling` or use `timings_json()` for a
/// compact string representation.
#[derive(Debug, Clone)]
pub struct ProfilingData {
    /// Total parse time in microseconds (set at the end)
    pub total_parse_us: Option<u64>,

    /// File accessor initialization time (mmap + config)
    pub file_accessor_init_us: Option<u64>,

    /// Time to parse binary with format-specific parser (e.g., LIEF for PE)
    pub structure_parse_us: Option<u64>,

    /// Time for byte feature extraction (histogram + entropy)
    pub byte_features_us: Option<u64>,

    /// Time for common file info collection (metadata)
    pub common_info_us: Option<u64>,

    /// Individual component timings
    pub component_timings: Vec<ComponentTiming>,
}

impl Default for ProfilingData {
    fn default() -> Self {
        Self::new()
    }
}

impl ProfilingData {
    pub fn new() -> Self {
        Self {
            total_parse_us: None,
            file_accessor_init_us: None,
            structure_parse_us: None,
            byte_features_us: None,
            common_info_us: None,
            component_timings: Vec::with_capacity(24),
        }
    }

    /// Record a component timing entry
    pub fn add_component(&mut self, name: &'static str, duration_us: u64) {
        self.component_timings.push(ComponentTiming {
            name,
            duration_us,
        });
    }

    /// Time a closure and record it as a component timing.
    /// When the `diagnostics` feature is disabled, runs the closure without timing.
    #[inline(always)]
    pub fn time_component<T, F>(&mut self, _name: &'static str, f: F) -> T
    where
        F: FnOnce() -> T,
    {
        #[cfg(feature = "diagnostics")]
        {
            let start = Instant::now();
            let result = f();
            let elapsed = start.elapsed().as_micros() as u64;
            self.add_component(_name, elapsed);
            result
        }
        #[cfg(not(feature = "diagnostics"))]
        {
            f()
        }
    }

    /// Build an ordered map of all timings in milliseconds with PascalCase keys.
    /// Used by `timings_json()` and the completion log.
    fn build_timings_map(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut timings = serde_json::Map::with_capacity(24);

        if let Some(us) = self.file_accessor_init_us {
            timings.insert("FileAccessorInit".to_string(), us_to_ms_value(us));
        }
        if let Some(us) = self.structure_parse_us {
            timings.insert("StructureParse".to_string(), us_to_ms_value(us));
        }
        for timing in &self.component_timings {
            let key = to_pascal_case(&timing.name);
            timings.insert(key, us_to_ms_value(timing.duration_us));
        }
        if let Some(us) = self.byte_features_us {
            timings.insert("ByteFeatures".to_string(), us_to_ms_value(us));
        }
        if let Some(us) = self.common_info_us {
            timings.insert("CommonInfo".to_string(), us_to_ms_value(us));
        }
        if let Some(us) = self.total_parse_us {
            timings.insert("Total".to_string(), us_to_ms_value(us));
        }

        timings
    }

    /// Generate a compact Timings JSON string (all values in ms).
    ///
    /// Example: `{"FileAccessorInit":0.82,"StructureParse":91.603,...,"Total":319.064}`
    pub fn timings_json(&self) -> String {
        serde_json::Value::Object(self.build_timings_map()).to_string()
    }

    /// Log the structured parse completion message with generic metadata only.
    ///
    /// Called from parser.rs with metadata from the parse result.
    /// No-op when the `diagnostics` feature is disabled.
    pub fn log_parse_completed(&self, _meta: &ParseCompletionMeta) {
        #[cfg(feature = "diagnostics")]
        {
            let timings = self.timings_json();
            let total_ms = self.total_parse_us.unwrap_or(0) as f64 / 1000.0;

            let msg = format!(
                "Parsing completed, File='{}', ParseSuccess='{}', FileType='{}', \
                 FileSubtype='{}', FileSizeBytes='{}', Errors='{}', \
                 TotalMs='{:.3}', Timings='{}'",
                _meta.file_path,
                _meta.parse_success,
                _meta.file_type,
                _meta.file_subtype,
                _meta.file_size_bytes,
                _meta.errors_count,
                total_ms,
                timings,
            );

            LOG.info(&msg);
        }
    }
}

/// Metadata for the parse completion log message.
/// Populated in parser.rs from ParseResult data.
/// Contains only generic fields that apply to all file types.
pub struct ParseCompletionMeta<'a> {
    pub file_path: &'a str,
    pub parse_success: bool,
    pub file_type: &'a str,
    pub file_subtype: &'a str,
    pub file_size_bytes: u64,
    pub errors_count: usize,
}

/// Record a stage elapsed time (microseconds) without logging.
///
/// The timing is included in the Timings dict on the completion log line.
///
/// # Example
///
/// ```rust,ignore
/// let start = Instant::now();
/// let accessor = FileAccessor::with_config(path, config)?;
/// profiling.file_accessor_init_us = Some(record_stage(start));
/// ```
/// Record a stage elapsed time (microseconds).
/// Returns 0 when the `diagnostics` feature is disabled.
#[inline(always)]
pub fn record_stage(_start: Instant) -> u64 {
    #[cfg(feature = "diagnostics")]
    { _start.elapsed().as_micros() as u64 }
    #[cfg(not(feature = "diagnostics"))]
    { 0 }
}

/// Convert microseconds to milliseconds as a JSON number (3 decimal places).
fn us_to_ms_value(us: u64) -> serde_json::Value {
    // Round to 3 decimal places to avoid floating point noise
    let ms = (us as f64 / 1000.0 * 1000.0).round() / 1000.0;
    serde_json::Value::Number(serde_json::Number::from_f64(ms).unwrap_or_else(|| serde_json::Number::from(0)))
}

/// Convert snake_case to PascalCase for Timings JSON keys.
/// "dos_header" -> "DosHeader", "rich_header" -> "RichHeader"
fn to_pascal_case(s: &str) -> String {
    s.split('_')
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                None => String::new(),
                Some(c) => {
                    let mut result = c.to_uppercase().to_string();
                    result.push_str(chars.as_str());
                    result
                }
            }
        })
        .collect()
}
