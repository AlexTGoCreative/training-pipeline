//! Feature extractor module
//!
//! Contains:
//! - FeatureVector: the output data structure with values[] and names[] for explainability
//! - extract_features(): main entry point that routes by file type and composes the final vector

use std::borrow::Cow;
use serde::Serialize;
use argus_parser::{ParseResult, ParsedData};
use argus_parser::parse::parser::{parse, FileType};
use argus_parser::extraction_config::ExtractionConfig;
use crate::diagnostics::profiling::ProfilingData;
#[cfg(feature = "diagnostics")]
use crate::diagnostics::logging::Logger;

#[cfg(feature = "diagnostics")]
const LOG: Logger = Logger::new("EXTRACTOR");

// ============================================================================
// FEATURE VECTOR
// ============================================================================

/// A feature vector containing numeric values and their corresponding names.
///
/// The `values` and `names` vectors are always the same length and aligned by index.
/// This allows for explainability - `names[i]` describes `values[i]`.
///
    /// Names use `Cow<'static, str>` to support both compile-time static names
    /// (zero-cost) and dynamically generated names.
#[derive(Debug, Clone, Serialize)]
pub struct FeatureVector {
    /// Numeric feature values for ML model consumption (e.g., XGBoost)
    values: Vec<f64>,

    /// Human-readable names for each feature (same length as values)
    names: Vec<Cow<'static, str>>,
}

impl FeatureVector {


    /// Create a feature vector with pre-allocated capacity
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            values: Vec::with_capacity(capacity),
            names: Vec::with_capacity(capacity),
        }
    }

    /// Add a single feature with a static name
    pub fn push(&mut self, name: &'static str, value: f64) {
        self.names.push(Cow::Borrowed(name));
        self.values.push(value);
    }

    /// Add a single feature with a dynamically generated name
    pub fn push_owned(&mut self, name: String, value: f64) {
        self.names.push(Cow::Owned(name));
        self.values.push(value);
    }

    /// Extend this vector with features from another vector
    pub fn extend(&mut self, other: FeatureVector) {
        self.values.extend(other.values);
        self.names.extend(other.names);
    }

    /// Get the numeric values as a slice (for passing to ML models)
    pub fn values(&self) -> &[f64] {
        &self.values
    }

    /// Get all feature names
    pub fn names(&self) -> &[Cow<'static, str>] {
        &self.names
    }

    /// Get the name of a feature at a specific index
    pub fn feature_name(&self, index: usize) -> Option<&str> {
        self.names.get(index).map(|cow| cow.as_ref())
    }

    /// Get the number of features
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Check if the feature vector is empty
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Iterate over (name, value) pairs
    pub fn iter(&self) -> impl Iterator<Item = (&str, f64)> + '_ {
        self.names.iter().map(|c| c.as_ref()).zip(self.values.iter().copied())
    }

    pub fn sort_by_name(&mut self) {
        let mut pairs: Vec<(Cow<'static, str>, f64)> = self.names
            .drain(..)
            .zip(self.values.drain(..))
            .collect();
        pairs.sort_by(|(a, _), (b, _)| a.as_ref().cmp(b.as_ref()));
        for (name, value) in pairs {
            self.names.push(name);
            self.values.push(value);
        }
    }
}

// ============================================================================
// DEFAULT CONFIGS & HIGH-LEVEL EXTRACTION API
// ============================================================================

const DEFAULT_PE_CONFIG:  &str = "structure:temp:1000,byte_features,slice:400:100:100:200";
const DEFAULT_PDF_CONFIG: &str = "structure:temp:1000,byte_features,slice:400:100:100:200";

pub(crate) fn default_config_for(file_type: FileType) -> &'static str {
    match file_type {
        FileType::PE  => DEFAULT_PE_CONFIG,
        FileType::PDF => DEFAULT_PDF_CONFIG,
    }
}

/// Parse a file and extract its ML feature vector in one call.
///
/// Intended for standalone FE testing and `examples/` binaries.
/// Uses the default extraction config for the given file type.
/// The engine uses `extract_features(&parse_result)` directly.
pub fn extract_for_file(path: &str, file_type: FileType) -> Option<FeatureVector> {
    let config = ExtractionConfig::from_string(default_config_for(file_type));
    let result = parse(path, file_type, Some(config)).ok()?;
    if result.common_data.parse_success != Some(true) {
        #[cfg(feature = "diagnostics")]
        LOG.error(&format!("Parse unsuccessful for '{}', skipping extraction", path));
        return None;
    }
    Some(extract_features(&result))
}

// ============================================================================
// MAIN EXTRACTOR ENTRY POINT
// ============================================================================

/// Extract features from a parsed file result
///
/// Routes to the appropriate extractor based on file type (PE or PDF)
/// and composes the final feature vector from all relevant extractors.
pub fn extract_features(result: &ParseResult) -> FeatureVector {
    #[cfg(feature = "diagnostics")]
    let start = std::time::Instant::now();

    #[cfg(feature = "diagnostics")]
    let file_path = result.common_data.file_path.as_deref().unwrap_or("unknown");

    let features = match &result.parsed_data {
        ParsedData::PE(pe_data) => {
            extract_pe_features(result, pe_data)
        }
        ParsedData::PDF(file_info) => {
            extract_pdf_features(result, file_info)
        }
    };

    #[cfg(feature = "diagnostics")]
    {
        let elapsed = start.elapsed().as_micros() as u64;
        let timings = format!("{{\"Total\":{:.3}}}", elapsed as f64 / 1000.0);
        LOG.info(&format!(
            "Extraction completed File='{}' FeatureCount={} Timings={}",
            file_path,
            features.len(),
            timings
        ));
    }

    features
}

// ============================================================================
// PE FEATURE COMPOSITION
// ============================================================================

use argus_parser::FileInfoPE;
use argus_parser::FileInfoPDF;

/// Extract all PE features by calling each PE extractor in order
fn extract_pe_features(result: &ParseResult, file_info: &FileInfoPE) -> FeatureVector {
    let mut profiling = ProfilingData::new();

    let mut features = FeatureVector::with_capacity(128);

    // Get the actual PE data from the wrapper (use default if None)
    let pe_data = match &file_info.pe {
        Some(data) => data,
        None => return features, // Return empty if no PE data
    };

    // Call each extractor and append to the final vector (alphabetical order)
    features.extend(profiling.time_component("byte_features", || crate::engineering::byte_features::extract(result)));
    features.extend(profiling.time_component("data_directory", || crate::engineering::pe::data_directory::extract(pe_data)));
    features.extend(profiling.time_component("debug", || crate::engineering::pe::debug::extract(pe_data)));
    features.extend(profiling.time_component("delay_imports", || crate::engineering::pe::delay_imports::extract(pe_data)));
    features.extend(profiling.time_component("dos_header", || crate::engineering::pe::dos_header::extract(pe_data)));
    features.extend(profiling.time_component("exceptions", || crate::engineering::pe::exceptions::extract(pe_data)));
    features.extend(profiling.time_component("exports", || crate::engineering::pe::exports::extract(pe_data)));
    features.extend(profiling.time_component("general", || crate::engineering::pe::general::extract(pe_data)));
    features.extend(profiling.time_component("header", || crate::engineering::pe::header::extract(pe_data)));
    features.extend(profiling.time_component("imports", || crate::engineering::pe::imports::extract(pe_data)));
    features.extend(profiling.time_component("load_configuration", || crate::engineering::pe::load_configuration::extract(pe_data)));
    features.extend(profiling.time_component("optional_header", || crate::engineering::pe::optional_header::extract(pe_data)));
    features.extend(profiling.time_component("overlay", || crate::engineering::pe::overlay::extract(pe_data)));
    features.extend(profiling.time_component("relocations", || crate::engineering::pe::relocations::extract(pe_data)));
    features.extend(profiling.time_component("resources", || crate::engineering::pe::resources::extract(pe_data)));
    features.extend(profiling.time_component("rich_header", || crate::engineering::pe::rich_header::extract(pe_data)));
    features.extend(profiling.time_component("sections", || crate::engineering::pe::sections::extract(pe_data)));
    features.extend(profiling.time_component("signatures", || crate::engineering::pe::signatures::extract(pe_data)));
    features.extend(profiling.time_component("symbols", || crate::engineering::pe::symbols::extract(pe_data)));
    features.extend(profiling.time_component("tls", || crate::engineering::pe::tls::extract(pe_data)));

    // Select the model-required prefix (427 features, exact selector.onnx
    // order, former-YARA slots zero-filled) from the internal feature set
    // built above.
    let mut features = crate::engineering::model_selection::select_pe_required(features);

    // Append new parser-derived features after the required prefix. These are
    // not consumed by selector.onnx's TreeEnsembleClassifier (which only reads
    // its own trained-on column indices) but add richer signal for future
    // models / explainability.
    features.extend(profiling.time_component("anomalies", || crate::engineering::pe::anomalies::extract(pe_data)));
    features.extend(profiling.time_component("header_flags", || crate::engineering::pe::header_flags::extract(pe_data)));
    features.extend(profiling.time_component("dll_char_flags", || crate::engineering::pe::dll_char_flags::extract(pe_data)));
    features.extend(profiling.time_component("section_topn", || crate::engineering::pe::section_topn::extract(pe_data)));
    features.extend(profiling.time_component("rich_header_ext", || crate::engineering::pe::rich_header_ext::extract(pe_data)));
    features.extend(profiling.time_component("import_categories_ext", || crate::engineering::pe::import_categories_ext::extract(pe_data)));

    #[cfg(feature = "diagnostics")]
    {
        let timings = profiling.timings_json();
        LOG.info(&format!("PE feature extraction breakdown Timings={}", timings));
    }

    features
}

// ============================================================================
// PDF FEATURE COMPOSITION
// ============================================================================

/// Extract all PDF features by calling each PDF extractor in order
fn extract_pdf_features(result: &ParseResult, file_info: &FileInfoPDF) -> FeatureVector {
    let pdf_data = match &file_info.pdf {
        Some(data) => data,
        None => return FeatureVector::with_capacity(0),
    };

    crate::engineering::pdf::pdf_feature::extract(result, pdf_data)
}
