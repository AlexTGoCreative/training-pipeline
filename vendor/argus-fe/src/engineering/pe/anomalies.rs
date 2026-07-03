//! Raw-bytes PE anomaly features (category = "anomalies")
//!
//! Surfaces `PEData.anomalies` (a `PeAnomalies` pre-scan computed directly on
//! mmap'd bytes before/regardless of LIEF parsing) as ML features. These catch
//! structural spec violations abused for evasion (corkami-style tiny/malformed
//! PEs) that LIEF may silently tolerate.

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::toolkit::math;

pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(20);
    let a = &pe_data.anomalies;

    let e_lfanew = a.e_lfanew.unwrap_or(0);
    let number_of_sections = a.number_of_sections.unwrap_or(0);
    let size_of_optional_header = a.size_of_optional_header.unwrap_or(0);

    let structural_anomaly_count = [
        a.e_lfanew_overlaps_dos_header,
        a.e_lfanew_beyond_file,
        a.e_lfanew_in_last_half,
        a.no_sections,
        a.size_of_optional_header_zero,
        a.section_raw_data_at_offset_zero,
        a.section_raw_data_beyond_file,
        a.section_table_beyond_file,
    ].iter().filter(|&&x| x).count() as f64;

    features.push("anomalies.pe_anomalies.e_lfanew", e_lfanew as f64);
    features.push("anomalies.pe_anomalies.e_lfanew_beyond_file", if a.e_lfanew_beyond_file { 1.0 } else { 0.0 });
    features.push("anomalies.pe_anomalies.e_lfanew_in_last_half", if a.e_lfanew_in_last_half { 1.0 } else { 0.0 });
    features.push("anomalies.pe_anomalies.e_lfanew_is_some", if a.e_lfanew.is_some() { 1.0 } else { 0.0 });
    features.push("anomalies.pe_anomalies.e_lfanew_overlaps_dos_header", if a.e_lfanew_overlaps_dos_header { 1.0 } else { 0.0 });
    features.push("anomalies.pe_anomalies.file_size_bytes_log", math::log_f64(a.file_size_bytes as f64 + 1.0, 10.0));
    features.push("anomalies.pe_anomalies.file_too_small", if a.file_too_small { 1.0 } else { 0.0 });
    features.push("anomalies.pe_anomalies.has_mz_magic", if a.has_mz_magic { 1.0 } else { 0.0 });
    features.push("anomalies.pe_anomalies.has_pe_signature", if a.has_pe_signature { 1.0 } else { 0.0 });
    features.push("anomalies.pe_anomalies.no_sections", if a.no_sections { 1.0 } else { 0.0 });
    features.push("anomalies.pe_anomalies.number_of_sections", number_of_sections as f64);
    features.push("anomalies.pe_anomalies.number_of_sections_is_some", if a.number_of_sections.is_some() { 1.0 } else { 0.0 });
    features.push("anomalies.pe_anomalies.section_raw_data_at_offset_zero", if a.section_raw_data_at_offset_zero { 1.0 } else { 0.0 });
    features.push("anomalies.pe_anomalies.section_raw_data_beyond_file", if a.section_raw_data_beyond_file { 1.0 } else { 0.0 });
    features.push("anomalies.pe_anomalies.section_table_beyond_file", if a.section_table_beyond_file { 1.0 } else { 0.0 });
    features.push("anomalies.pe_anomalies.size_of_optional_header", size_of_optional_header as f64);
    features.push("anomalies.pe_anomalies.size_of_optional_header_is_some", if a.size_of_optional_header.is_some() { 1.0 } else { 0.0 });
    features.push("anomalies.pe_anomalies.size_of_optional_header_zero", if a.size_of_optional_header_zero { 1.0 } else { 0.0 });
    features.push("anomalies.pe_anomalies.structural_anomaly_count", structural_anomaly_count);
    features.push("anomalies.pe_anomalies.valid_magic_and_signature", if a.has_mz_magic && a.has_pe_signature { 1.0 } else { 0.0 });

    features
}
