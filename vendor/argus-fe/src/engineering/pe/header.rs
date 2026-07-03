//! PE header feature extraction for PE files
//! Extracts features from PE file headers and characteristics.

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::toolkit::{encoding, stats, math};

const KNOWN_CHARACTERISTICS: &[&str] = &[
    "RELOCS_STRIPPED",
    "EXECUTABLE_IMAGE",
    "LINE_NUMS_STRIPPED",
    "LOCAL_SYMS_STRIPPED",
    "AGGRESSIVE_WS_TRIM",
    "LARGE_ADDRESS_AWARE",
    "BYTES_REVERSED_LO",
    "BIT32_MACHINE",
    "DEBUG_STRIPPED",
    "REMOVABLE_RUN_FROM_SWAP",
    "NET_RUN_FROM_SWAP",
    "SYSTEM",
    "DLL",
    "UP_SYSTEM_ONLY",
    "BYTES_REVERSED_HI",
];

const NUM_MURMURHASH_BINS: u32 = 16;

/// Flags that should be present in modern PE files — absence is suspicious.
const EXPECTED_CHARACTERISTICS: &[&str] = &[
    "EXECUTABLE_IMAGE",
    "LINE_NUMS_STRIPPED",
    "LOCAL_SYMS_STRIPPED",
];

/// Flags that should NOT be present in modern PE files — presence is suspicious.
const UNEXPECTED_CHARACTERISTICS: &[&str] = &[
    "AGGRESSIVE_WS_TRIM",
    "BYTES_REVERSED_LO",
    "BYTES_REVERSED_HI",
    "UP_SYSTEM_ONLY",
    "REMOVABLE_RUN_FROM_SWAP",
    "NET_RUN_FROM_SWAP",
];

const TIMESTAMP_FUTURE_THRESHOLD: u32 = 1798761600; 
const TIMESTAMP_ANCIENT_THRESHOLD: u32 = 946684800;

pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(30);
    let header = &pe_data.header;

    extract_characteristics_list_info(header, &mut features);
    extract_header_info(header, &mut features);

    features
}

fn extract_header_info(
    header: &argus_parser::types::pe::header::HeaderInfo,
    features: &mut FeatureVector,
) {
    let number_of_sections = header.number_of_sections.unwrap_or(0);
    let numberof_sections = number_of_sections as f64;
    let sections_is_suspicious = if number_of_sections <= 1 || number_of_sections > 15 { 1.0 } else { 0.0 };

    let time_date_stamp = header.time_date_stamp.unwrap_or(0);
    let timestamp_is_zero = if time_date_stamp == 0 { 1.0 } else { 0.0 };
    let timestamp_is_future = if time_date_stamp > TIMESTAMP_FUTURE_THRESHOLD { 1.0 } else { 0.0 };
    let timestamp_is_ancient = if time_date_stamp > 0 && time_date_stamp < TIMESTAMP_ANCIENT_THRESHOLD { 1.0 } else { 0.0 };
    let timestamp_log = math::log_f64((time_date_stamp + 1) as f64, 10.0);

    let has_symbol_table = if header.pointer_to_symbol_table.unwrap_or(0) != 0 { 1.0 } else { 0.0 };
    let has_symbols = if header.number_of_symbols.unwrap_or(0) != 0 { 1.0 } else { 0.0 };

    let size_of_optional_header = header.size_of_optional_header.unwrap_or(0);
    let sizeof_optional_header = size_of_optional_header as f64;
    let optional_header_nonstandard = if size_of_optional_header != 0xE0 && size_of_optional_header != 0xF0 { 1.0 } else { 0.0 };

    features.push("header.header_info.has_symbol_table",            has_symbol_table);
    features.push("header.header_info.has_symbols",                 has_symbols);
    features.push("header.header_info.numberof_sections",           numberof_sections);
    features.push("header.header_info.optional_header_nonstandard", optional_header_nonstandard);
    features.push("header.header_info.sections_is_suspicious",      sections_is_suspicious);
    features.push("header.header_info.sizeof_optional_header",      sizeof_optional_header);
    features.push("header.header_info.timestamp_is_ancient",        timestamp_is_ancient);
    features.push("header.header_info.timestamp_is_future",         timestamp_is_future);
    features.push("header.header_info.timestamp_is_zero",           timestamp_is_zero);
    features.push("header.header_info.timestamp_log",               timestamp_log);
}

fn extract_characteristics_list_info(
    header: &argus_parser::types::pe::header::HeaderInfo,
    features: &mut FeatureVector,
) {
    let mut known_count: u32 = 0;
    let mut unknown_bins: Vec<i64> = Vec::with_capacity(header.characteristics_list.len());

    for &c in &header.characteristics_list {
        if KNOWN_CHARACTERISTICS.contains(&c) {
            known_count += 1;
        } else {
            unknown_bins.push(encoding::murmurhash_str(c, NUM_MURMURHASH_BINS) as i64);
        }
    }

    let characteristics_count = header.characteristics_list.len() as f64;
    let characteristics_known_count = known_count as f64;
    let characteristics_unknown_count = unknown_bins.len() as f64;

    let characteristics_unknown_bins_mode: f64;
    let characteristics_unknown_bins_avg: f64;
    let characteristics_unknown_bins_max: f64;

    if !unknown_bins.is_empty() {
        characteristics_unknown_bins_mode = stats::mode(&unknown_bins).unwrap_or(0) as f64;
        characteristics_unknown_bins_avg = stats::avg_i64(&unknown_bins);
        characteristics_unknown_bins_max = *unknown_bins.iter().max().unwrap() as f64;
    } else {
        characteristics_unknown_bins_mode = 0.0;
        characteristics_unknown_bins_avg = 0.0;
        characteristics_unknown_bins_max = 0.0;
    }

    let char_set: std::collections::HashSet<&str> = header.characteristics_list.iter().copied().collect();

    let missing_expected = EXPECTED_CHARACTERISTICS.iter()
        .filter(|f| !char_set.contains(**f))
        .count() as f64;
    let present_unexpected = UNEXPECTED_CHARACTERISTICS.iter()
        .filter(|f| char_set.contains(**f))
        .count() as f64;

    features.push("header.characteristics_list_info.characteristics_anomaly_missing_expected",  missing_expected);
    features.push("header.characteristics_list_info.characteristics_anomaly_present_unexpected", present_unexpected);
    features.push("header.characteristics_list_info.characteristics_count",                     characteristics_count);
    features.push("header.characteristics_list_info.characteristics_known_count",               characteristics_known_count);
    features.push("header.characteristics_list_info.characteristics_unknown_bins_avg",          characteristics_unknown_bins_avg);
    features.push("header.characteristics_list_info.characteristics_unknown_bins_max",          characteristics_unknown_bins_max);
    features.push("header.characteristics_list_info.characteristics_unknown_bins_mode",         characteristics_unknown_bins_mode);
    features.push("header.characteristics_list_info.characteristics_unknown_count",             characteristics_unknown_count);
}
