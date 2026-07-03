//! General PE feature extraction
//!
//! Extracts top-level PE metadata features:
//! - Architecture encoding
//! - Entry point (log-transformed and zero flag)
//! - DLL flag

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::toolkit::math;

/// Map architecture string to integer code (case-insensitive)
///
///   0 = unknown / other
///   1 = x86
///   2 = x64
///   3 = ARM
///   4 = ARM64
///   5 = IA64
fn architecture_code(arch: &str) -> f64 {
    match arch {
        "x86"   => 1.0,
        "x64"   => 2.0,
        "ARM"   => 3.0,
        "ARM64" => 4.0,
        "IA64"  => 5.0,
        _       => 0.0,
    }
}

/// Extract general top-level PE features
pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(5);

    let architecture     = architecture_code(pe_data.architecture);
    let entry_point_log  = if pe_data.entry_point > 0 {
        math::log_i64(pe_data.entry_point as i64, std::f64::consts::E)
    } else {
        0.0
    };
    let is_entry_point_0 = if pe_data.entry_point == 0 { 1.0 } else { 0.0 };
    let is_dll           = if pe_data.is_dll { 1.0 } else { 0.0 };
    let is_exe_and_entry_point_0 = if !pe_data.is_dll && pe_data.entry_point == 0 { 1.0 } else { 0.0 };

    features.push("general.top.architecture",     architecture);
    features.push("general.top.entry_point_log",  entry_point_log);
    features.push("general.top.is_dll",           is_dll);
    features.push("general.top.is_entry_point_0", is_entry_point_0);
    features.push("general.top.is_exe_and_entry_point_0", is_exe_and_entry_point_0);

    features
}
