//! PE collector module
//!
//! Aggregates all PE analysis modules into a single result structure.
//! Each component extraction is individually profiled.

use std::time::Instant;

use crate::types::pe::FileInfoPE;
use crate::parse::errors::ErrorCollector;
use crate::parse::file_accessor::FileAccessor;
use crate::diagnostics::profiling::{ProfilingData, record_stage};
use super::signatures;
use super::dos_header;
use super::header;
use super::optional_header;
use super::data_directories;
use super::sections;
use super::imports;
use super::delay_imports;
use super::tls;
use super::relocations;
use super::exports;
use super::debug;
use super::resources;
use super::rich_header;
use super::load_configuration;
use super::exceptions;
use super::symbols;
use super::overlay;
use crate::parse::errors::collect_binary;
use super::anomalies;
use super::raw::aggregator;

/// Collect all PE information from various modules
///
/// This function extracts PE structure information using LIEF:
/// - Headers (DOS, PE, Optional headers)
/// - Sections, imports, exports, resources, etc.
/// - Signatures, debug info, TLS, relocations, etc.
///
/// Strategy handling:
/// - Structure parsing uses accessor.get_parser_path() (respects ParserStrategy)
/// - Each component extraction is individually timed and recorded in ProfilingData.
pub fn collect_pe_info(
    accessor: &FileAccessor,
    common_data: &mut crate::types::general::common::CommonData,
    error_collector: &mut ErrorCollector,
    profiling: &mut ProfilingData,
) -> FileInfoPE {
    let config = accessor.config();

    common_data.file_type = Some("PE");
    let mut result = FileInfoPE::default();

    // Anomaly pre-scan — runs on every PE regardless of which parser succeeds.
    // Zero cost: a handful of byte reads on already-mmap'd data.
    let mmap_data = accessor.mmap().data();
    let pe_anomalies = profiling.time_component("pe_anomalies", || {
        anomalies::scan_pe_anomalies(mmap_data)
    });

    // Extract structure features if enabled.
    // LIEF runs against a temporary ErrorCollector so its failure errors
    // are not forwarded to the caller when the lenient fallback succeeds.
    let mut lief_collector = ErrorCollector::new();
    let pe = if config.features.parse_structure {
        let lief_start = Instant::now();
        let pe = collect_binary("PE", &mut lief_collector, || {
            let path = accessor.get_parser_path().ok()?;
            let lief_config = lief::pe::ParserConfig::with_all_options();
            lief::pe::Binary::parse_with_config(&path, &lief_config)
        });
        profiling.structure_parse_us = Some(record_stage(lief_start));
        pe
    } else {
        None
    };

    // If LIEF parsing succeeded, extract all LIEF-based features
    if let Some(pe) = pe {
        common_data.is_valid_file_type = Some(true);

        // Basic PE information
        let characteristics = pe.header().characteristics();
        let machine = pe.header().machine();
        let architecture = match machine {
            lief::pe::headers::MachineType::I386 => "x86",
            lief::pe::headers::MachineType::AMD64 => "x64",
            lief::pe::headers::MachineType::ARM => "ARM",
            lief::pe::headers::MachineType::ARM64 => "ARM64",
            lief::pe::headers::MachineType::IA64 => "IA64",
            _ => "Unknown",
        };

        let is_dll = characteristics.contains(lief::pe::headers::Characteristics::DLL);
        let entry_point = pe.optional_header().addressof_entrypoint();

        // Extract each component with individual profiling
        let dos_hdr = profiling.time_component("dos_header", || {
            dos_header::extract_dos_header(&pe, error_collector)
        });
        let rich_hdr = profiling.time_component("rich_header", || {
            rich_header::extract_rich_header(&pe, error_collector)
        });
        let hdr = profiling.time_component("header", || {
            header::extract_header(&pe, error_collector)
        });
        let opt_hdr = profiling.time_component("optional_header", || {
            optional_header::extract_optional_header(&pe, error_collector)
        });
        let data_dirs = profiling.time_component("data_directories", || {
            data_directories::extract_data_directories(&pe, error_collector)
        });
        let sects = profiling.time_component("sections", || {
            sections::extract_sections(&pe, error_collector)
        });
        let imps = profiling.time_component("imports", || {
            imports::extract_imports(&pe, error_collector)
        });
        let delay_imps = profiling.time_component("delay_imports", || {
            delay_imports::extract_delay_imports(&pe, error_collector)
        });
        let tls_info = profiling.time_component("tls", || {
            tls::extract_tls(&pe, error_collector)
        });
        let relocs = profiling.time_component("relocations", || {
            relocations::extract_relocations(&pe, error_collector)
        });
        let exps = profiling.time_component("exports", || {
            exports::extract_exports(&pe, error_collector)
        });
        let dbg = profiling.time_component("debug", || {
            debug::extract_debug(&pe, error_collector)
        });
        let load_cfg = profiling.time_component("load_configuration", || {
            load_configuration::extract_load_configuration(&pe, error_collector)
        });
        let excepts = profiling.time_component("exceptions", || {
            exceptions::extract_exceptions(&pe, error_collector)
        });
        let sigs = profiling.time_component("signatures", || {
            signatures::extract_signatures(&pe, error_collector)
        });
        let res = profiling.time_component("resources", || {
            resources::extract_resources(&pe, error_collector)
        });
        let syms = profiling.time_component("symbols", || {
            symbols::extract_symbols(&pe, error_collector)
        });
        let ovl = profiling.time_component("overlay", || {
            overlay::extract_overlay(&pe, error_collector)
        });

        // Build complete PEData structure
        result.pe = Some(crate::types::pe::pe_result::PEData {
            architecture,
            is_dll,
            entry_point,
            dos_header: dos_hdr,
            rich_header: rich_hdr,
            header: hdr,
            optional_header: opt_hdr,
            data_directories: data_dirs,
            sections: sects,
            imports: imps,
            delay_imports: delay_imps,
            tls: tls_info,
            relocations: relocs,
            exports: exps,
            debug: dbg,
            load_configuration: load_cfg,
            exceptions: excepts,
            signatures: sigs,
            resources: res,
            symbols: syms,
            overlay: ovl,
            anomalies: pe_anomalies,
        });
    } else {
        // LIEF failed — attempt lenient raw-bytes fallback
        let raw_start = Instant::now();
        let raw = profiling.time_component("raw_parser", || {
            aggregator::parse_lenient(mmap_data, error_collector)
        });
        profiling.structure_parse_us = Some(record_stage(raw_start));
        if let Some(raw) = raw {
            // Lenient parse succeeded: discard LIEF errors (they are spurious
            // for files that Windows loads fine), emit a single warning.
            error_collector.add_warning(
                "Structure parsed via lenient raw-bytes fallback (LIEF failed)".into(),
                None,
            );
            common_data.is_valid_file_type = Some(true);
            common_data.file_subtype = Some(raw.file_subtype);
            result.pe = Some(crate::types::pe::pe_result::PEData {
                architecture:  raw.architecture,
                is_dll:        raw.is_dll,
                entry_point:   raw.entry_point,
                dos_header:    raw.dos_header,
                header:        raw.header,
                optional_header: raw.optional_header,
                sections:      raw.sections,
                imports:       raw.imports,
                exports:       raw.exports,
                delay_imports: raw.delay_imports,
                anomalies:     pe_anomalies,
                ..Default::default()
            });
        } else {
            // Both LIEF and lenient failed — propagate LIEF errors.
            for e in lief_collector.errors() {
                error_collector.add(e.clone());
            }
            common_data.is_valid_file_type = Some(false);
        }
    }

    result
}