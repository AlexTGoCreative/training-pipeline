//! Profiling module for measuring feature extraction performance
//!
//! Tracks execution time for each component extraction and overall processing.
//! Profiling data is logged as a compact Timings dict (ms) on completion.
//!
//! Log messages use structured Key='Value' format matching the parser's
//! logging conventions, with a Timings JSON object in the completion log.

#![allow(dead_code)]
#![allow(unused_imports)]

use std::time::Instant;
#[cfg(feature = "diagnostics")]
use super::logging::Logger;

/// Logger for all profiling/extraction messages
#[cfg(feature = "diagnostics")]
const LOG: Logger = Logger::new("EXTRACTOR");

/// Timing information for a single component extraction
#[derive(Debug, Clone)]
pub struct ComponentTiming {
    /// Component name (e.g., "dos_header", "imports", "byte_features")
    pub name: &'static str,
    /// Duration in microseconds
    pub duration_us: u64,
}

/// Profiling data collected during feature extraction.
///
/// Access programmatically or use `timings_json()` for a
/// compact string representation.
#[derive(Debug, Clone)]
pub struct ProfilingData {
    /// Total extraction time in microseconds (set at the end)
    pub total_extraction_us: Option<u64>,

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
            total_extraction_us: None,
            component_timings: Vec::with_capacity(32),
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
        let mut timings = serde_json::Map::with_capacity(32);

        for timing in &self.component_timings {
            let key = to_pascal_case(&timing.name);
            timings.insert(key, us_to_ms_value(timing.duration_us));
        }
        
        if let Some(us) = self.total_extraction_us {
            timings.insert("Total".to_string(), us_to_ms_value(us));
        }

        timings
    }

    /// Generate a compact Timings JSON string (all values in ms).
    ///
    /// Example: `{"DosHeader":0.82,"Imports":91.603,...,"Total":319.064}`
    pub fn timings_json(&self) -> String {
        serde_json::Value::Object(self.build_timings_map()).to_string()
    }

    /// Log the structured extraction completion message.
    ///
    /// No-op when the `diagnostics` feature is disabled.
    pub fn log_extraction_completed(&self, _file_path: &str, _feature_count: usize) {
        #[cfg(feature = "diagnostics")]
        {
            let timings = self.timings_json();
            let message = format!(
                "Extraction completed File='{}' FeatureCount={} Timings={}",
                _file_path, _feature_count, timings
            );
            LOG.info(&message);
        }
    }
}

// ============================================================================
// Helpers
// ============================================================================

/// Convert microseconds to milliseconds as a JSON Number.
fn us_to_ms_value(us: u64) -> serde_json::Value {
    serde_json::Value::Number(serde_json::Number::from_f64(us as f64 / 1000.0).unwrap())
}

/// Convert snake_case to PascalCase.
///
/// Example: `"dos_header"` → `"DosHeader"`
fn to_pascal_case(s: &str) -> String {
    s.split('_')
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => first.to_uppercase().chain(chars).collect(),
            }
        })
        .collect()
}
