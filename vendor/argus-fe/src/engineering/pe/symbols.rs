//! COFF Symbol feature extraction for PE files
//!
//! Two sub-functions (alphabetical order):
//! - symbol_entry_info: value distribution, type analysis, auxiliary symbols, name bins
//! - symbol_table_info: counts, name analysis, storage class analysis, section distribution

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::toolkit::{encoding, stats, math};

const NUM_MURMURHASH_BINS: u32 = 16;

// COFF base type constants
const COFF_TYPE_NULL: u16 = 0x00;
const COFF_TYPE_FUNCTION: u16 = 0x20; // complex type: function (encoded in high nibble)

// Standard COFF storage classes (IMAGE_SYM_CLASS_*)
const KNOWN_STORAGE_CLASSES: &[&str] = &[
    "NULL",
    "AUTOMATIC",
    "EXTERNAL",
    "STATIC",
    "REGISTER",
    "EXTERNAL_DEF",
    "LABEL",
    "UNDEFINED_LABEL",
    "MEMBER_OF_STRUCT",
    "ARGUMENT",
    "STRUCT_TAG",
    "MEMBER_OF_UNION",
    "UNION_TAG",
    "TYPE_DEFINITION",
    "UNDEFINED_STATIC",
    "ENUM_TAG",
    "MEMBER_OF_ENUM",
    "REGISTER_PARAM",
    "BIT_FIELD",
    "BLOCK",
    "FUNCTION",
    "END_OF_STRUCT",
    "FILE",
    "SECTION",
    "WEAK_EXTERNAL",
    "CLR_TOKEN",
    "END_OF_FUNCTION",
];

/// Extract symbol features from PE data.
/// Replicates Python SymbolsAggregator exactly (symbol_entry_info + symbol_table_info).
pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(38);
    // Python FeatureAggregator sorts functions alphabetically:
    // "symbol_entry_info" < "symbol_table_info"
    extract_symbol_entry_info(pe_data, &mut features);
    extract_symbol_table_info(pe_data, &mut features);
    features
}

/// Replicates Python extract_symbol_entry_info()
fn extract_symbol_entry_info(pe_data: &PEData, features: &mut FeatureVector) {
    let symbols = &pe_data.symbols;
    let num_symbols = symbols.len();

    if symbols.is_empty() {
        // Alphabetical order — all zeros when empty
        features.push("symbols.symbol_entry_info.avg_aux_symbols", 0.0);
        features.push("symbols.symbol_entry_info.avg_value", 0.0);
        features.push("symbols.symbol_entry_info.avg_value_log", 0.0);
        features.push("symbols.symbol_entry_info.function_type_ratio", 0.0);
        features.push("symbols.symbol_entry_info.has_aux_symbols", 0.0);
        features.push("symbols.symbol_entry_info.max_aux_symbols", 0.0);
        features.push("symbols.symbol_entry_info.max_value", 0.0);
        features.push("symbols.symbol_entry_info.max_value_log", 0.0);
        features.push("symbols.symbol_entry_info.name_bins_avg", 0.0);
        features.push("symbols.symbol_entry_info.name_bins_max", 0.0);
        features.push("symbols.symbol_entry_info.name_bins_mode", 0.0);
        features.push("symbols.symbol_entry_info.num_function_type", 0.0);
        features.push("symbols.symbol_entry_info.num_nonzero_value", 0.0);
        features.push("symbols.symbol_entry_info.num_null_type", 0.0);
        features.push("symbols.symbol_entry_info.num_zero_value", 0.0);
        features.push("symbols.symbol_entry_info.total_aux_symbols", 0.0);
        return;
    }

    // ── Type analysis ──
    let mut num_function_type = 0usize;
    let mut num_null_type = 0usize;

    for sym in symbols {
        let t = sym.r#type.unwrap_or(0);
        if t == COFF_TYPE_NULL {
            num_null_type += 1;
        } else if t & 0xF0 == COFF_TYPE_FUNCTION {
            num_function_type += 1;
        }
    }

    let function_type_ratio = if num_symbols > 0 {
        num_function_type as f64 / num_symbols as f64
    } else {
        0.0
    };

    // ── Auxiliary symbol analysis ──
    let aux_counts: Vec<i64> = symbols.iter()
        .map(|s| s.number_of_aux_symbols.unwrap_or(0) as i64)
        .collect();
    let total_aux: i64 = aux_counts.iter().sum();
    let has_aux_symbols = if total_aux > 0 { 1.0 } else { 0.0 };
    let avg_aux_symbols = stats::avg_i64(&aux_counts);
    let max_aux_symbols = *aux_counts.iter().max().unwrap_or(&0);

    // ── Value distribution ──
    let values: Vec<i64> = symbols.iter()
        .map(|s| s.value.unwrap_or(0) as i64)
        .collect();
    let zero_val = values.iter().filter(|&&v| v == 0).count();
    let nonzero_val = num_symbols - zero_val;

    let nonzero_values: Vec<i64> = values.iter().filter(|&&v| v > 0).copied().collect();
    let (avg_value, max_value) = if !nonzero_values.is_empty() {
        (
            stats::avg_i64(&nonzero_values),
            *nonzero_values.iter().max().unwrap_or(&0) as f64,
        )
    } else {
        (0.0, 0.0)
    };
    let avg_value_log = math::log_f64(avg_value + 1.0, 10.0);
    let max_value_log = math::log_f64(max_value + 1.0, 10.0);

    // ── Name murmurhash binning ──
    let names: Vec<String> = symbols.iter()
        .filter_map(|s| s.name.as_ref())
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect();

    let (name_bins_avg, name_bins_max, name_bins_mode) = if !names.is_empty() {
        let name_bins: Vec<i64> = names.iter()
            .map(|n| encoding::murmurhash_str(n, NUM_MURMURHASH_BINS) as i64)
            .collect();
        (
            stats::avg_i64(&name_bins),
            *name_bins.iter().max().unwrap_or(&0) as f64,
            stats::mode(&name_bins).unwrap_or(0) as f64,
        )
    } else {
        (0.0, 0.0, 0.0)
    };

    // Alphabetical order (matches Python FeatureAggregator sorted dict output)
    features.push("symbols.symbol_entry_info.avg_aux_symbols", avg_aux_symbols);
    features.push("symbols.symbol_entry_info.avg_value", avg_value);
    features.push("symbols.symbol_entry_info.avg_value_log", avg_value_log);
    features.push("symbols.symbol_entry_info.function_type_ratio", function_type_ratio);
    features.push("symbols.symbol_entry_info.has_aux_symbols", has_aux_symbols);
    features.push("symbols.symbol_entry_info.max_aux_symbols", max_aux_symbols as f64);
    features.push("symbols.symbol_entry_info.max_value", max_value);
    features.push("symbols.symbol_entry_info.max_value_log", max_value_log);
    features.push("symbols.symbol_entry_info.name_bins_avg", name_bins_avg);
    features.push("symbols.symbol_entry_info.name_bins_max", name_bins_max);
    features.push("symbols.symbol_entry_info.name_bins_mode", name_bins_mode);
    features.push("symbols.symbol_entry_info.num_function_type", num_function_type as f64);
    features.push("symbols.symbol_entry_info.num_nonzero_value", nonzero_val as f64);
    features.push("symbols.symbol_entry_info.num_null_type", num_null_type as f64);
    features.push("symbols.symbol_entry_info.num_zero_value", zero_val as f64);
    features.push("symbols.symbol_entry_info.total_aux_symbols", total_aux as f64);
}

/// Replicates Python extract_symbol_table_info()
fn extract_symbol_table_info(pe_data: &PEData, features: &mut FeatureVector) {
    let symbols = &pe_data.symbols;
    let num_symbols = symbols.len();

    if symbols.is_empty() {
        // Alphabetical order — all zeros when empty
        features.push("symbols.symbol_table_info.num_absolute_section", 0.0);
        features.push("symbols.symbol_table_info.num_debug_section", 0.0);
        features.push("symbols.symbol_table_info.num_external", 0.0);
        features.push("symbols.symbol_table_info.num_file_storage", 0.0);
        features.push("symbols.symbol_table_info.num_function_storage", 0.0);
        features.push("symbols.symbol_table_info.num_label_storage", 0.0);
        features.push("symbols.symbol_table_info.num_named", 0.0);
        features.push("symbols.symbol_table_info.num_normal_section", 0.0);
        features.push("symbols.symbol_table_info.num_other_storage", 0.0);
        features.push("symbols.symbol_table_info.num_section_storage", 0.0);
        features.push("symbols.symbol_table_info.num_static", 0.0);
        features.push("symbols.symbol_table_info.num_symbols", 0.0);
        features.push("symbols.symbol_table_info.num_undefined_section", 0.0);
        features.push("symbols.symbol_table_info.num_unnamed", 0.0);
        features.push("symbols.symbol_table_info.storage_class_bins_avg", 0.0);
        features.push("symbols.symbol_table_info.storage_class_bins_mode", 0.0);
        features.push("symbols.symbol_table_info.undefined_section_ratio", 0.0);
        features.push("symbols.symbol_table_info.unique_name_count", 0.0);
        features.push("symbols.symbol_table_info.unique_sections", 0.0);
        features.push("symbols.symbol_table_info.unique_storage_classes", 0.0);
        features.push("symbols.symbol_table_info.unknown_storage_class_count", 0.0);
        features.push("symbols.symbol_table_info.unnamed_ratio", 0.0);
        return;
    }

    // ── Name analysis ──
    let mut named_count = 0usize;
    let mut unnamed_count = 0usize;
    let mut all_names: Vec<String> = Vec::new();

    for sym in symbols {
        match &sym.name {
            Some(name) => {
                let trimmed = name.trim();
                if trimmed.is_empty() {
                    unnamed_count += 1;
                } else {
                    named_count += 1;
                    all_names.push(trimmed.to_string());
                }
            }
            None => {
                unnamed_count += 1;
            }
        }
    }

    let unnamed_ratio = if num_symbols > 0 {
        unnamed_count as f64 / num_symbols as f64
    } else {
        0.0
    };
    let unique_name_count = {
        let mut unique = all_names.clone();
        unique.sort_unstable();
        unique.dedup();
        unique.len()
    };

    // ── Storage class analysis ──
    let mut external_count = 0usize;
    let mut static_count = 0usize;
    let mut function_count = 0usize;
    let mut file_count = 0usize;
    let mut section_count = 0usize;
    let mut label_count = 0usize;
    let mut other_count = 0usize;
    let mut unknown_count = 0usize;
    let mut all_classes: Vec<String> = Vec::new();

    for sym in symbols {
        let sc = match sym.storage_class {
            Some(c) => c.trim().to_uppercase(),
            None => continue,
        };
        if sc.is_empty() {
            continue;
        }
        all_classes.push(sc.clone());

        match sc.as_str() {
            "EXTERNAL" => external_count += 1,
            "STATIC" => static_count += 1,
            "FUNCTION" => function_count += 1,
            "FILE" => file_count += 1,
            "SECTION" => section_count += 1,
            "LABEL" | "UNDEFINED_LABEL" => label_count += 1,
            _ => {
                if KNOWN_STORAGE_CLASSES.iter().any(|&k| k == sc) {
                    other_count += 1;
                } else {
                    unknown_count += 1;
                }
            }
        }
    }

    let unique_storage_classes = {
        let mut unique = all_classes.clone();
        unique.sort_unstable();
        unique.dedup();
        unique.len()
    };

    let (storage_class_bins_avg, storage_class_bins_mode) = if !all_classes.is_empty() {
        let class_bins: Vec<i64> = all_classes.iter()
            .map(|c| encoding::murmurhash_str(c, NUM_MURMURHASH_BINS) as i64)
            .collect();
        (
            stats::avg_i64(&class_bins),
            stats::mode(&class_bins).unwrap_or(0) as f64,
        )
    } else {
        (0.0, 0.0)
    };

    // ── Section number analysis ──
    let mut undefined_section_count = 0usize;
    let mut absolute_section_count = 0usize;
    let mut debug_section_count = 0usize;
    let mut normal_section_count = 0usize;
    let mut normal_sections_set: Vec<i16> = Vec::new();

    for sym in symbols {
        match sym.section_number {
            None => {}
            Some(0) => undefined_section_count += 1,
            Some(-1) => absolute_section_count += 1,
            Some(-2) => debug_section_count += 1,
            Some(n) if n > 0 => {
                normal_section_count += 1;
                normal_sections_set.push(n);
            }
            Some(_) => {}
        }
    }

    let unique_sections = {
        normal_sections_set.sort_unstable();
        normal_sections_set.dedup();
        normal_sections_set.len()
    };

    let undefined_section_ratio = if num_symbols > 0 {
        undefined_section_count as f64 / num_symbols as f64
    } else {
        0.0
    };

    // Alphabetical order (matches Python FeatureAggregator sorted dict output)
    features.push("symbols.symbol_table_info.num_absolute_section", absolute_section_count as f64);
    features.push("symbols.symbol_table_info.num_debug_section", debug_section_count as f64);
    features.push("symbols.symbol_table_info.num_external", external_count as f64);
    features.push("symbols.symbol_table_info.num_file_storage", file_count as f64);
    features.push("symbols.symbol_table_info.num_function_storage", function_count as f64);
    features.push("symbols.symbol_table_info.num_label_storage", label_count as f64);
    features.push("symbols.symbol_table_info.num_named", named_count as f64);
    features.push("symbols.symbol_table_info.num_normal_section", normal_section_count as f64);
    features.push("symbols.symbol_table_info.num_other_storage", other_count as f64);
    features.push("symbols.symbol_table_info.num_section_storage", section_count as f64);
    features.push("symbols.symbol_table_info.num_static", static_count as f64);
    features.push("symbols.symbol_table_info.num_symbols", num_symbols as f64);
    features.push("symbols.symbol_table_info.num_undefined_section", undefined_section_count as f64);
    features.push("symbols.symbol_table_info.num_unnamed", unnamed_count as f64);
    features.push("symbols.symbol_table_info.storage_class_bins_avg", storage_class_bins_avg);
    features.push("symbols.symbol_table_info.storage_class_bins_mode", storage_class_bins_mode);
    features.push("symbols.symbol_table_info.undefined_section_ratio", undefined_section_ratio);
    features.push("symbols.symbol_table_info.unique_name_count", unique_name_count as f64);
    features.push("symbols.symbol_table_info.unique_sections", unique_sections as f64);
    features.push("symbols.symbol_table_info.unique_storage_classes", unique_storage_classes as f64);
    features.push("symbols.symbol_table_info.unknown_storage_class_count", unknown_count as f64);
    features.push("symbols.symbol_table_info.unnamed_ratio", unnamed_ratio);
}
