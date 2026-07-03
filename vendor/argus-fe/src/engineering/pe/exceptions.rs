//! Exception/Unwind information feature extraction for PE files
//!
//! Replicates the Python implementation exactly.
//! Extracts aggregated exception table and unwind information features.

use crate::extractor::FeatureVector;
use argus_parser::{ExceptionInfo, PEData};
use argus_parser::toolkit::{math, stats};

const UNWIND_FLAG_EHANDLER: u8 = 0x01;
const UNWIND_FLAG_UHANDLER: u8 = 0x02;
const UNWIND_FLAG_CHAININFO: u8 = 0x04;

/// Extract exception handling features from PE data
pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(23);
    let exceptions = &pe_data.exceptions;

    extract_exception_table_info(exceptions, &mut features);
    extract_unwind_info(exceptions, &mut features);

    features
}

fn extract_exception_table_info(exceptions: &[ExceptionInfo], features: &mut FeatureVector) {
    let entry_count = exceptions.len();
    let entry_count_i64 = i64::try_from(entry_count).unwrap_or(i64::MAX);
    let num_entries_log = math::log_i64(entry_count_i64 + 1, 10.0);

    let mut func_sizes = Vec::with_capacity(entry_count);
    let mut entry_sizes = Vec::with_capacity(entry_count);

    for exc in exceptions {
        if let (Some(start), Some(end)) = (exc.rva_start, exc.rva_end) {
            if end > start {
                func_sizes.push((end - start) as i64);
            }
        }
        if let Some(size) = exc.size {
            entry_sizes.push(size as i64);
        }
    }

    let avg_entry_size = if !entry_sizes.is_empty() { stats::avg_i64(&entry_sizes) } else { 0.0 };
    let max_entry_size = if !entry_sizes.is_empty() { entry_sizes.iter().max().copied().unwrap_or(0) as f64 } else { 0.0 };

    let avg_func_size  = if !func_sizes.is_empty() { stats::avg_i64(&func_sizes) } else { 0.0 };
    let max_func_size  = if !func_sizes.is_empty() { func_sizes.iter().max().copied().unwrap_or(0) as f64 } else { 0.0 };
    let min_func_size  = if !func_sizes.is_empty() { func_sizes.iter().min().copied().unwrap_or(0) as f64 } else { 0.0 };
    let total_func_size: i64 = func_sizes.iter().sum();
    let total_func_size_log = math::log_i64(total_func_size + 1, 10.0);

    // Push in alphabetical order to match Python's sorted dict output
    features.push("exceptions.exception_table_info.avg_entry_size", avg_entry_size);
    features.push("exceptions.exception_table_info.avg_func_size", avg_func_size);
    features.push("exceptions.exception_table_info.max_entry_size", max_entry_size);
    features.push("exceptions.exception_table_info.max_func_size", max_func_size);
    features.push("exceptions.exception_table_info.min_func_size", min_func_size);
    features.push("exceptions.exception_table_info.num_entries", entry_count as f64);
    features.push("exceptions.exception_table_info.num_entries_log", num_entries_log);
    features.push("exceptions.exception_table_info.total_func_size", total_func_size as f64);
    features.push("exceptions.exception_table_info.total_func_size_log", total_func_size_log);
}

fn extract_unwind_info(exceptions: &[ExceptionInfo], features: &mut FeatureVector) {
    let entry_count = exceptions.len();

    let mut handler_count = 0usize;
    let mut chained_count = 0usize;
    let mut prologue_sizes = Vec::with_capacity(entry_count);
    let mut opcode_counts = Vec::with_capacity(entry_count);
    let mut frame_register_set_count = 0usize;
    let mut ehandler_count = 0usize;
    let mut uhandler_count = 0usize;
    let mut chaininfo_count = 0usize;

    for exc in exceptions {
        let uw = &exc.unwind_info;

        if let Some(size) = uw.sizeof_prologue {
            prologue_sizes.push(size as i64);
        }

        if let Some(count) = uw.count_opcodes {
            opcode_counts.push(count as i64);
        }

        if uw.frame_register.map_or(false, |v| v != 0) {
            frame_register_set_count += 1;
        }

        if uw.exception_handler.map_or(false, |v| v != 0) {
            handler_count += 1;
        }

        if uw.chained_info.map_or(false, |v| v != 0) {
            chained_count += 1;
        }

        let flags = uw.flags.unwrap_or(0);
        if flags & UNWIND_FLAG_EHANDLER != 0 {
            ehandler_count += 1;
        }
        if flags & UNWIND_FLAG_UHANDLER != 0 {
            uhandler_count += 1;
        }
        if flags & UNWIND_FLAG_CHAININFO != 0 {
            chaininfo_count += 1;
        }
    }

    let handler_ratio = if entry_count > 0 {
        math::div_f64(handler_count as f64, entry_count as f64)
    } else {
        0.0
    };
    let chained_ratio = if entry_count > 0 {
        math::div_f64(chained_count as f64, entry_count as f64)
    } else {
        0.0
    };
    let frame_register_set_ratio = if entry_count > 0 {
        math::div_f64(frame_register_set_count as f64, entry_count as f64)
    } else {
        0.0
    };

    let avg_opcode_count  = if !opcode_counts.is_empty() { stats::avg_i64(&opcode_counts) } else { 0.0 };
    let max_opcode_count  = if !opcode_counts.is_empty() { opcode_counts.iter().max().copied().unwrap_or(0) as f64 } else { 0.0 };
    let total_opcode_count: i64 = opcode_counts.iter().sum();

    let avg_prologue_size = if !prologue_sizes.is_empty() { stats::avg_i64(&prologue_sizes) } else { 0.0 };
    let max_prologue_size = if !prologue_sizes.is_empty() { prologue_sizes.iter().max().copied().unwrap_or(0) as f64 } else { 0.0 };

    // Push in alphabetical order to match Python's sorted dict output
    features.push("exceptions.unwind_info.avg_opcode_count", avg_opcode_count);
    features.push("exceptions.unwind_info.avg_prologue_size", avg_prologue_size);
    features.push("exceptions.unwind_info.chained_count", chained_count as f64);
    features.push("exceptions.unwind_info.chained_ratio", chained_ratio);
    features.push("exceptions.unwind_info.chaininfo_flag_count", chaininfo_count as f64);
    features.push("exceptions.unwind_info.ehandler_flag_count", ehandler_count as f64);
    features.push("exceptions.unwind_info.frame_register_set_count", frame_register_set_count as f64);
    features.push("exceptions.unwind_info.frame_register_set_ratio", frame_register_set_ratio);
    features.push("exceptions.unwind_info.handler_count", handler_count as f64);
    features.push("exceptions.unwind_info.handler_ratio", handler_ratio);
    features.push("exceptions.unwind_info.max_opcode_count", max_opcode_count);
    features.push("exceptions.unwind_info.max_prologue_size", max_prologue_size);
    features.push("exceptions.unwind_info.total_opcode_count", total_opcode_count as f64);
    features.push("exceptions.unwind_info.uhandler_flag_count", uhandler_count as f64);
}
