//! Debug information feature extraction for PE files
//!
//! Replicates the Python implementation exactly.
//! Extracts features from PE debug information.

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::toolkit::{encoding, stats, math};
use std::collections::HashSet;

const KNOWN_PDB_ALGORITHMS: &[&str] = &["SHA256", "SHA384", "SHA512", "MD5", "SHA1"];
const KNOWN_EX_DLL_CHARACTERISTICS: &[&str] = &[
    "CET_COMPAT",
    "CET_COMPAT_STRICT_MODE",
    "CET_SET_CONTEXT_IP_VALIDATION_RELAXED_MODE",
    "CET_DYNAMIC_APIS_ALLOW_IN_PROC",
    "CET_RESERVED_1",
    "CET_RESERVED_2",
    "FORWARD_CFI_COMPAT",
];
const KNOWN_POGO_PATTERNS: &[&str] = &[".text", ".data", ".rdata", ".pdata"];
const NUM_MURMURHASH_BINS: u32 = 16;

/// Extract debug information features from PE data
pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(62);

    extract_debug_details_info(pe_data, &mut features);
    extract_debug_directory_info(pe_data, &mut features);

    features
}

/// Extract presence flags and size info for each debug type
fn extract_debug_directory_info(pe_data: &PEData, features: &mut FeatureVector) {
    let debug = &pe_data.debug;

    // Check if each debug entry is present (has a non-empty debug_type)
    let has_code_view = debug.code_view.debug_type.is_some();
    let has_pogo = debug.pogo.debug_type.is_some();
    let has_repro = debug.repro.debug_type.is_some();
    let has_pdb_checksum = debug.pdb_checksum.debug_type.is_some();
    let has_vc_feature = debug.vc_feature.debug_type.is_some();
    let has_ex_dll = debug.ex_dll_characteristics.debug_type.is_some();
    let has_fpo = debug.fpo.debug_type.is_some();
    let has_generic = debug.generic.debug_type.is_some();

    let size_code_view = if has_code_view { debug.code_view.sizeof_data.unwrap_or(0) } else { 0 };
    let size_pogo = if has_pogo { debug.pogo.sizeof_data.unwrap_or(0) } else { 0 };
    let size_repro = if has_repro { debug.repro.sizeof_data.unwrap_or(0) } else { 0 };
    let size_pdb_checksum = if has_pdb_checksum { debug.pdb_checksum.sizeof_data.unwrap_or(0) } else { 0 };
    let size_vc_feature = if has_vc_feature { debug.vc_feature.sizeof_data.unwrap_or(0) } else { 0 };
    let size_ex_dll = if has_ex_dll { debug.ex_dll_characteristics.sizeof_data.unwrap_or(0) } else { 0 };
    let size_fpo = if has_fpo { debug.fpo.sizeof_data.unwrap_or(0) } else { 0 };
    let size_generic = if has_generic { debug.generic.sizeof_data.unwrap_or(0) } else { 0 };

    let present_count = [has_code_view, has_pogo, has_repro, has_pdb_checksum,
                         has_vc_feature, has_ex_dll, has_fpo, has_generic]
                         .iter().filter(|&&x| x).count();

    let total_sizeof_data = size_code_view + size_pogo + size_repro + size_pdb_checksum +
                            size_vc_feature + size_ex_dll + size_fpo + size_generic;

    let total_sizeof_data_log = math::log_f64((total_sizeof_data + 1) as f64, 10.0);

    // Add features in ALPHABETICAL order to match Python's sorted output
    features.push("debug.debug_directory_info.code_view_sizeof_data", size_code_view as f64);
    features.push("debug.debug_directory_info.ex_dll_characteristics_sizeof_data", size_ex_dll as f64);
    features.push("debug.debug_directory_info.fpo_sizeof_data", size_fpo as f64);
    features.push("debug.debug_directory_info.generic_sizeof_data", size_generic as f64);
    features.push("debug.debug_directory_info.has_code_view", if has_code_view { 1.0 } else { 0.0 });
    features.push("debug.debug_directory_info.has_ex_dll_characteristics", if has_ex_dll { 1.0 } else { 0.0 });
    features.push("debug.debug_directory_info.has_fpo", if has_fpo { 1.0 } else { 0.0 });
    features.push("debug.debug_directory_info.has_generic", if has_generic { 1.0 } else { 0.0 });
    features.push("debug.debug_directory_info.has_pdb_checksum", if has_pdb_checksum { 1.0 } else { 0.0 });
    features.push("debug.debug_directory_info.has_pogo", if has_pogo { 1.0 } else { 0.0 });
    features.push("debug.debug_directory_info.has_repro", if has_repro { 1.0 } else { 0.0 });
    features.push("debug.debug_directory_info.has_vc_feature", if has_vc_feature { 1.0 } else { 0.0 });
    features.push("debug.debug_directory_info.pdb_checksum_sizeof_data", size_pdb_checksum as f64);
    features.push("debug.debug_directory_info.pogo_sizeof_data", size_pogo as f64);
    features.push("debug.debug_directory_info.present_count", present_count as f64);
    features.push("debug.debug_directory_info.repro_sizeof_data", size_repro as f64);
    features.push("debug.debug_directory_info.total_sizeof_data", total_sizeof_data as f64);
    features.push("debug.debug_directory_info.total_sizeof_data_log", total_sizeof_data_log);
    features.push("debug.debug_directory_info.vc_feature_sizeof_data", size_vc_feature as f64);
}

/// Extract detailed features from CodeView, VC features, ex DLL chars, and entry counts
/// Direct translation of Python extract_debug_details_info()
fn extract_debug_details_info(pe_data: &PEData, features: &mut FeatureVector) {
    let debug = &pe_data.debug;

    // CodeView features
    let has_cv = debug.code_view.debug_type.is_some();
    let (cv_age, cv_has_filename, cv_has_guid, cv_filename_bin, cv_filename_length) = if has_cv {
        let age = debug.code_view.age.unwrap_or(0);
        let has_filename = debug.code_view.filename.as_ref().map_or(false, |f| !f.is_empty());
        let has_guid = debug.code_view.guid.as_ref().map_or(false, |g| !g.is_empty());

        let (filename_bin, filename_length) = if let Some(ref filename) = debug.code_view.filename {
            let normalized = filename.trim().to_lowercase();
            let bin = encoding::murmurhash_str(&normalized, NUM_MURMURHASH_BINS);
            (bin, filename.len())
        } else {
            (0, 0)
        };

        (age, has_filename, has_guid, filename_bin, filename_length)
    } else {
        (0, false, false, 0, 0)
    };

    // PDB Checksum features
    let has_pdb_cs = debug.pdb_checksum.debug_type.is_some();
    let (pdb_checksum_known_algo, pdb_checksum_algo_bin) = if has_pdb_cs {
        if let Some(ref algo) = debug.pdb_checksum.algorithm {
            let algo_upper = algo.trim().to_uppercase();
            let known = KNOWN_PDB_ALGORITHMS.iter().any(|&k| k == algo_upper);
            let bin = if !algo_upper.is_empty() {
                encoding::murmurhash_str(&algo_upper, NUM_MURMURHASH_BINS)
            } else {
                0
            };
            (known, bin)
        } else {
            (false, 0)
        }
    } else {
        (false, 0)
    };

    // VC Feature security features
    let has_vc = debug.vc_feature.debug_type.is_some();
    let (vc_pre_vcpp, vc_c_cpp, vc_gs, vc_sdl, vc_guards, vc_security_total) = if has_vc {
        let pre_vcpp = debug.vc_feature.pre_vcpp.unwrap_or(0);
        let c_cpp = debug.vc_feature.c_cpp.unwrap_or(0);
        let gs = debug.vc_feature.gs.unwrap_or(0);
        let sdl = debug.vc_feature.sdl.unwrap_or(0);
        let guards = debug.vc_feature.guards.unwrap_or(0);
        let security_total = gs as i64 + sdl as i64 + guards as i64;
        (pre_vcpp, c_cpp, gs, sdl, guards, security_total)
    } else {
        (0, 0, 0, 0, 0, 0)
    };

    // Ex DLL Characteristics features
    let has_ex = debug.ex_dll_characteristics.debug_type.is_some();
    let (ex_dll_count, ex_dll_known_count, ex_dll_unknown_count, ex_dll_has_cet, ex_dll_unknown_bins_mode) = if has_ex {
        let chars = &debug.ex_dll_characteristics.extended_characteristics;
        let count = chars.len();

        let mut known_count = 0;
        let mut unknown_bins = Vec::with_capacity(count);
        let mut has_cet = false;

        for char_str in chars {
            let trimmed = char_str.trim();
            if KNOWN_EX_DLL_CHARACTERISTICS.contains(&trimmed) {
                known_count += 1;
                if trimmed.starts_with("CET_") {
                    has_cet = true;
                }
            } else {
                let bin = encoding::murmurhash_str(trimmed, NUM_MURMURHASH_BINS) as i64;
                unknown_bins.push(bin);
            }
        }

        let unknown_bins_mode = if !unknown_bins.is_empty() {
            stats::mode(&unknown_bins).unwrap_or(0)
        } else {
            0
        };

        (count, known_count, unknown_bins.len(), has_cet, unknown_bins_mode)
    } else {
        (0, 0, 0, false, 0)
    };

    // POGO features
    let has_pogo = debug.pogo.debug_type.is_some();
    let (pogo_num_entries, pogo_total_size, pogo_unique_section_count, 
         pogo_section_name_bins_mode, pogo_section_name_bins_avg, pogo_section_name_bins_max,
         pogo_known_section_count, pogo_unknown_section_count) = if has_pogo {
        let entries = &debug.pogo.entries;
        let num_entries = entries.len();
        
        if num_entries > 0 {
            let total_size: u32 = entries.iter()
                .filter_map(|e| e.size)
                .sum();
            
            // POGO section name analysis
            let mut section_names = Vec::with_capacity(num_entries);
            for entry in entries {
                if let Some(ref name) = entry.name {
                    let trimmed = name.trim();
                    if !trimmed.is_empty() {
                        section_names.push(trimmed.to_string());
                    }
                }
            }
            
            if !section_names.is_empty() {
                let unique_count = section_names.iter().collect::<HashSet<_>>().len();
                
                let name_bins: Vec<i64> = section_names.iter()
                    .map(|n| encoding::murmurhash_str(&n.to_lowercase(), NUM_MURMURHASH_BINS) as i64)
                    .collect();
                
                let bins_mode = stats::mode(&name_bins).unwrap_or(0);
                let bins_avg = stats::avg_i64(&name_bins);
                let bins_max = *name_bins.iter().max().unwrap_or(&0);
                
                let known_count = section_names.iter()
                    .filter(|n| KNOWN_POGO_PATTERNS.iter().any(|&p| n.to_lowercase() == p))
                    .count();
                let unknown_count = section_names.len() - known_count;
                
                (num_entries, total_size, unique_count, bins_mode, bins_avg, bins_max, known_count, unknown_count)
            } else {
                (num_entries, total_size, 0, 0, 0.0, 0, 0, 0)
            }
        } else {
            (0, 0, 0, 0, 0.0, 0, 0, 0)
        }
    } else {
        (0, 0, 0, 0, 0.0, 0, 0, 0)
    };

    // FPO features
    let has_fpo = debug.fpo.debug_type.is_some();
    let (fpo_num_entries, fpo_use_seh_count, fpo_proc_size_avg, fpo_proc_size_max, fpo_proc_size_sum,
         fpo_nb_locals_avg, fpo_nb_locals_max, fpo_nb_locals_sum, fpo_use_bp_count, fpo_use_bp_ratio,
         fpo_prolog_size_avg, fpo_prolog_size_max, fpo_prolog_size_sum) = if has_fpo {
        let entries = &debug.fpo.entries;
        let num_entries = entries.len();
        
        if num_entries > 0 {
            let seh_count = entries.iter()
                .filter(|e| e.use_seh.unwrap_or(false))
                .count();
            
            // Detailed FPO field analysis
            let proc_sizes: Vec<i64> = entries.iter()
                .filter_map(|e| e.proc_size.map(|s| s as i64))
                .collect();
            
            let nb_locals_list: Vec<i64> = entries.iter()
                .filter_map(|e| e.nb_locals.map(|n| n as i64))
                .collect();
            
            let use_bp_count = entries.iter()
                .filter(|e| e.use_bp.unwrap_or(false))
                .count();
            
            let prolog_sizes: Vec<i64> = entries.iter()
                .filter_map(|e| e.prolog_size.map(|s| s as i64))
                .collect();
            
            let proc_avg = if !proc_sizes.is_empty() { stats::avg_i64(&proc_sizes) } else { 0.0 };
            let proc_max = proc_sizes.iter().max().copied().unwrap_or(0);
            let proc_sum: i64 = proc_sizes.iter().sum();
            
            let locals_avg = if !nb_locals_list.is_empty() { stats::avg_i64(&nb_locals_list) } else { 0.0 };
            let locals_max = nb_locals_list.iter().max().copied().unwrap_or(0);
            let locals_sum: i64 = nb_locals_list.iter().sum();
            
            let bp_ratio = math::div_f64(use_bp_count as f64, num_entries as f64);
            
            let prolog_avg = if !prolog_sizes.is_empty() { stats::avg_i64(&prolog_sizes) } else { 0.0 };
            let prolog_max = prolog_sizes.iter().max().copied().unwrap_or(0);
            let prolog_sum: i64 = prolog_sizes.iter().sum();
            
            (num_entries, seh_count, proc_avg, proc_max, proc_sum,
             locals_avg, locals_max, locals_sum, use_bp_count, bp_ratio,
             prolog_avg, prolog_max, prolog_sum)
        } else {
            (0, 0, 0.0, 0, 0, 0.0, 0, 0, 0, 0.0, 0.0, 0, 0)
        }
    } else {
        (0, 0, 0.0, 0, 0, 0.0, 0, 0, 0, 0.0, 0.0, 0, 0)
    };

    // Add features in ALPHABETICAL order to match Python's sorted output
    features.push("debug.debug_details_info.codeview_age", cv_age as f64);
    features.push("debug.debug_details_info.codeview_filename_bin", cv_filename_bin as f64);
    features.push("debug.debug_details_info.codeview_filename_length", cv_filename_length as f64);
    features.push("debug.debug_details_info.codeview_has_filename", if cv_has_filename { 1.0 } else { 0.0 });
    features.push("debug.debug_details_info.codeview_has_guid", if cv_has_guid { 1.0 } else { 0.0 });
    features.push("debug.debug_details_info.ex_dll_chars_count", ex_dll_count as f64);
    features.push("debug.debug_details_info.ex_dll_chars_has_cet", if ex_dll_has_cet { 1.0 } else { 0.0 });
    features.push("debug.debug_details_info.ex_dll_chars_known_count", ex_dll_known_count as f64);
    features.push("debug.debug_details_info.ex_dll_chars_unknown_bins_mode", ex_dll_unknown_bins_mode as f64);
    features.push("debug.debug_details_info.ex_dll_chars_unknown_count", ex_dll_unknown_count as f64);
    features.push("debug.debug_details_info.fpo_nb_locals_avg", fpo_nb_locals_avg);
    features.push("debug.debug_details_info.fpo_nb_locals_max", fpo_nb_locals_max as f64);
    features.push("debug.debug_details_info.fpo_nb_locals_sum", fpo_nb_locals_sum as f64);
    features.push("debug.debug_details_info.fpo_num_entries", fpo_num_entries as f64);
    features.push("debug.debug_details_info.fpo_proc_size_avg", fpo_proc_size_avg);
    features.push("debug.debug_details_info.fpo_proc_size_max", fpo_proc_size_max as f64);
    features.push("debug.debug_details_info.fpo_proc_size_sum", fpo_proc_size_sum as f64);
    features.push("debug.debug_details_info.fpo_prolog_size_avg", fpo_prolog_size_avg);
    features.push("debug.debug_details_info.fpo_prolog_size_max", fpo_prolog_size_max as f64);
    features.push("debug.debug_details_info.fpo_prolog_size_sum", fpo_prolog_size_sum as f64);
    features.push("debug.debug_details_info.fpo_use_bp_count", fpo_use_bp_count as f64);
    features.push("debug.debug_details_info.fpo_use_bp_ratio", fpo_use_bp_ratio);
    features.push("debug.debug_details_info.fpo_use_seh_count", fpo_use_seh_count as f64);
    features.push("debug.debug_details_info.pdb_checksum_algorithm_bin", pdb_checksum_algo_bin as f64);
    features.push("debug.debug_details_info.pdb_checksum_known_algorithm", if pdb_checksum_known_algo { 1.0 } else { 0.0 });
    features.push("debug.debug_details_info.pogo_known_section_count", pogo_known_section_count as f64);
    features.push("debug.debug_details_info.pogo_num_entries", pogo_num_entries as f64);
    features.push("debug.debug_details_info.pogo_section_name_bins_avg", pogo_section_name_bins_avg);
    features.push("debug.debug_details_info.pogo_section_name_bins_max", pogo_section_name_bins_max as f64);
    features.push("debug.debug_details_info.pogo_section_name_bins_mode", pogo_section_name_bins_mode as f64);
    features.push("debug.debug_details_info.pogo_total_size", pogo_total_size as f64);
    features.push("debug.debug_details_info.pogo_unique_section_count", pogo_unique_section_count as f64);
    features.push("debug.debug_details_info.pogo_unknown_section_count", pogo_unknown_section_count as f64);
    features.push("debug.debug_details_info.vcfeature_c_cpp", vc_c_cpp as f64);
    features.push("debug.debug_details_info.vcfeature_gs", vc_gs as f64);
    features.push("debug.debug_details_info.vcfeature_guards", vc_guards as f64);
    features.push("debug.debug_details_info.vcfeature_pre_vcpp", vc_pre_vcpp as f64);
    features.push("debug.debug_details_info.vcfeature_sdl", vc_sdl as f64);
    features.push("debug.debug_details_info.vcfeature_security_total", vc_security_total as f64);
}
