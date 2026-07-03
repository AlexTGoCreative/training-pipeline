use crate::types::general::common::CommonData;
use crate::types::general::byte_features::ByteFeatures;
#[cfg(feature = "fta")]
use crate::parse::fta::detection::{detect_file_type_fta, normalise_fta_type_id};
use std::time::Instant;
use super::errors::{ParserError, ErrorCollector};
use super::formats;
use super::file_accessor::FileAccessor;
use super::extraction_config::ExtractionConfig;
use crate::diagnostics::profiling::{ProfilingData, ParseCompletionMeta, record_stage};
use crate::types::pe::FileInfoPE;
use crate::types::pdf::FileInfoPDF;
use crate::types::general::embedded_objects::EmbeddedObjects;
use super::byte_features::{byte_histogram, byte_entropy_histogram};
use crate::detector::pe as pe_detector;
use serde::Serialize;

#[cfg(feature = "diagnostics")]
use crate::logging::Logger;

#[cfg(feature = "diagnostics")]
const LOG: Logger = Logger::new("PARSER");

#[derive(Debug, Clone, Copy)]
pub enum FileType {
    PE,
    PDF,
}

impl FileType {
    /// Map a normalised FTA `typeID` string to a `FileType` variant.
    ///
    /// Returns `None` for types Argus does not support.
    #[cfg(feature = "fta")]
    pub fn from_fta_type_id(type_id: &str) -> Option<Self> {
        match normalise_fta_type_id(type_id) {
            "PE"    => Some(FileType::PE),
            "PDF"   => Some(FileType::PDF),
            _       => None,
        }
    }
}

/// Detect the `FileType` of a file using the FTA engine.
///
/// Requires the FTA engine to be initialised via [`crate::parse::init::init_parser`].
/// The SDK performs magic-byte detection — no manual type hint is needed.
///
/// # Errors
/// Returns a `String` error if the engine is not initialised, the SDK call fails,
/// or the detected type is not supported by Argus.
pub fn detect_file_type(path: &str) -> Result<FileType, String> {
    #[cfg(all(feature = "diagnostics", feature = "fta"))]
    let detect_start = Instant::now();

    // Without the `fta` feature, no detection is available.
    #[cfg(not(feature = "fta"))]
    {
        let _ = path;
        return Err("file type detection requires the `fta` feature".to_string());
    }

    #[cfg(feature = "fta")]
    {
        let type_id = detect_file_type_fta(path)
            .map_err(|e| format!("FTA detection failed: {e}"))?;

        #[cfg(feature = "diagnostics")]
        LOG.info(&format!(
            "FileType detection, DetectedType='{}', Method='fta', DetectMs='{:.3}'",
            type_id,
            detect_start.elapsed().as_micros() as f64 / 1000.0,
        ));

        FileType::from_fta_type_id(&type_id)
            .ok_or_else(|| format!("Unsupported file type detected: {type_id}"))
    }
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum ParsedData {
    PE(FileInfoPE),
    PDF(FileInfoPDF),
}

#[derive(Debug, Serialize)]
pub struct ParseResult {
    pub common_data: CommonData,
    #[serde(flatten)]
    pub parsed_data: ParsedData,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_features: Option<ByteFeatures>,
    /// Raw FTA engine result (present only if the FTA engine was initialised via `init_parser`)
    #[serde(rename = "fta", skip_serializing_if = "Option::is_none")]
    pub fta_result: Option<serde_json::Value>,
    #[serde(skip_serializing)]
    pub profiling: ProfilingData,

    /// Embedded objects extracted from the file (polyglot payloads, hyperlinks, etc.).
    /// Format-agnostic: currently populated by PDF only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub embedded_objects: Option<EmbeddedObjects>,
}

/// Main parse function
///
/// **Parameters:**
/// - `path`: Path to file
/// - `file_type`: Type of file (PE, PDF)
/// - `config`: Optional extraction config. If None, defaults to LIEF+histogram+entropy with optimized strategies
pub fn parse(
    path: &str,
    file_type: FileType,
    config: Option<ExtractionConfig>
) -> Result<ParseResult, ParserError> {
    #[cfg(feature = "diagnostics")]
    {
        let file_type_str = match file_type {
            FileType::PE    => "PE",
            FileType::PDF   => "PDF",
        };
        LOG.info(&format!(
            "Parsing started, File='{}', FileType='{}'",
            path, file_type_str
        ));
    }

    let extraction_config = config.unwrap_or_else(ExtractionConfig::default);
    let accessor = FileAccessor::with_config(path, extraction_config)?;
    parse_impl(accessor, file_type, path)
}

/// Parse from an in-memory byte buffer without filesystem I/O.
///
/// Useful for scanning embedded/carved payloads that are already in memory.
pub fn parse_from_bytes(
    data: Vec<u8>,
    file_type: FileType,
    config: Option<ExtractionConfig>,
) -> Result<ParseResult, ParserError> {
    let extraction_config = config.unwrap_or_else(ExtractionConfig::default);
    let accessor = FileAccessor::from_bytes(data, extraction_config);
    parse_impl(accessor, file_type, "<in-memory>")
}

/// Shared implementation for both file-backed and in-memory parsing.
fn parse_impl(
    accessor: FileAccessor,
    file_type: FileType,
    path_label: &str,
) -> Result<ParseResult, ParserError> {
    let total_start = Instant::now();
    let mut profiling = ProfilingData::new();

    let mut common_data = CommonData::default();
    let mut error_collector = ErrorCollector::new();

    // Derive subtype from the already-mapped bytes — no extra I/O.
    let raw = accessor.mmap().data();
    common_data.file_subtype = match file_type {
        FileType::PE    => pe_detector::detect_pe(raw).map(|r| r.subtype.as_str()),
        FileType::PDF   => None,
    };

    // Extract file-type agnostic byte features
    let byte_features = if accessor.config().features.byte_features {
        let byte_features_start = Instant::now();
        let histogram = byte_histogram::compute(accessor.get_aggregated_data());
        let entropy_histogram = byte_entropy_histogram::compute_sliced(accessor.get_slices_data());
        let shannon_entropy = byte_entropy_histogram::compute_shannon_entropy_sliced(accessor.get_slices_data());
        profiling.byte_features_us = Some(record_stage(byte_features_start));
        Some(ByteFeatures {
            histogram,
            entropy_histogram,
            shannon_entropy,
        })
    } else {
        None
    };

    // Parse the file format
    let mut embedded_objects: Option<EmbeddedObjects> = None;
    let parsed_data = match file_type {
        FileType::PE => {
            ParsedData::PE(formats::pe::pe_collector::collect_pe_info(
                &accessor,
                &mut common_data,
                &mut error_collector,
                &mut profiling,
            ))
        },
        FileType::PDF => {
            let output = formats::pdf::pdf_collector::collect_pdf_info(
                &accessor,
                &mut common_data,
                &mut error_collector,
                &mut profiling,
            );
            embedded_objects = output.embedded_objects;
            ParsedData::PDF(output.file_info)
        },
    };

    // Collect common filesystem fields
    let common_start = Instant::now();
    if !accessor.file_path().is_empty() {
        formats::common::collect_common_info(&mut common_data, accessor.file_path())?;
    } else {
        common_data.file_size = Some(accessor.file_size());
        common_data.file_exists = None;
    }
    profiling.common_info_us = Some(record_stage(common_start));

    formats::common::set_parse_result(
        &mut common_data,
        error_collector.errors().to_vec(),
        error_collector.warnings(),
    );

    profiling.total_parse_us = Some(total_start.elapsed().as_micros() as u64);

    profiling.log_parse_completed(&ParseCompletionMeta {
        file_path: path_label,
        parse_success: common_data.parse_success.unwrap_or(false),
        file_type: common_data.file_type.unwrap_or("Unknown"),
        file_subtype: common_data.file_subtype.unwrap_or("N/A"),
        file_size_bytes: common_data.file_size.unwrap_or(0),
        errors_count: error_collector.count(),
    });

    Ok(ParseResult {
        common_data,
        parsed_data,
        byte_features,
        fta_result: None,
        profiling,
        embedded_objects,
    })
}
