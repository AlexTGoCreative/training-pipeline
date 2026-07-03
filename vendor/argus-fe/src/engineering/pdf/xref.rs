//! Cross-reference table feature extraction (category = "xref")

use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::{math, stats};

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(14);
    let xref = &pdf.xref;

    let total_size = xref.total_size as f64;
    let sections = xref.sections.as_deref().unwrap_or(&[]);

    let mut total_entry_count: usize = 0;
    let mut in_use_count: usize = 0;
    let mut compressed_count: usize = 0;
    let mut entries_per_section: Vec<f64> = Vec::new();
    let mut all_generations: Vec<u16> = Vec::new();

    for section in sections {
        let entries = section.entries.as_deref().unwrap_or(&[]);
        let entry_count = entries.len();
        entries_per_section.push(entry_count as f64);
        total_entry_count += entry_count;

        for entry in entries {
            if entry.in_use { in_use_count += 1; }
            if entry.compressed { compressed_count += 1; }
            all_generations.push(entry.generation);
        }
    }

    features.push("xref.extract_xref_info.avg_entries_per_section",
        if !entries_per_section.is_empty() { stats::avg_f64(&entries_per_section) } else { 0.0 });
    features.push("xref.extract_xref_info.compressed_count", compressed_count as f64);
    features.push("xref.extract_xref_info.compressed_ratio",
        if total_entry_count > 0 { compressed_count as f64 / total_entry_count as f64 } else { 0.0 });
    features.push("xref.extract_xref_info.has_nonzero_generation",
        if all_generations.iter().any(|&g| g > 0) { 1.0 } else { 0.0 });
    features.push("xref.extract_xref_info.in_use_count", in_use_count as f64);
    features.push("xref.extract_xref_info.in_use_ratio",
        if total_entry_count > 0 { in_use_count as f64 / total_entry_count as f64 } else { 0.0 });
    features.push("xref.extract_xref_info.max_entries_per_section",
        entries_per_section.iter().cloned().fold(0.0_f64, f64::max));
    features.push("xref.extract_xref_info.max_generation",
        all_generations.iter().cloned().max().unwrap_or(0) as f64);
    features.push("xref.extract_xref_info.section_count", sections.len() as f64);
    features.push("xref.extract_xref_info.total_entry_count", total_entry_count as f64);
    features.push("xref.extract_xref_info.total_size", total_size);
    features.push("xref.extract_xref_info.total_size_log", math::log_f64(total_size + 1.0, 10.0));
    features.push("xref.extract_xref_info.uses_xref_streams", if xref.uses_xref_streams { 1.0 } else { 0.0 });

    features
}
