//! Export extraction from PE binaries

use lief::pe::Binary as PEBinary;
use lief::pe::export::Entry;
use lief::generic::Symbol;
use crate::types::pe::exports::{ExportInfo, ExportEntryInfo, ForwardInformation};
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Extract export information from the PE binary
pub fn extract_exports(pe: &PEBinary, error_collector: &mut ErrorCollector) -> ExportInfo {
    let export = collect_component_part(BinaryComponent::PEExports, error_collector, || {
        pe.export()
    });
    
    match export {
        Some(export) => {
            ExportInfo {
                export_flags: Some(export.export_flags()),
                timestamp: Some(export.timestamp()),
                major_version: Some(export.major_version()),
                minor_version: Some(export.minor_version()),
                ordinal_base: Some(export.ordinal_base()),
                name: Some(export.name()),
                export_addr_table_cnt: Some(export.export_addr_table_cnt()),
                names_addr_table_cnt: Some(export.names_addr_table_cnt()),
                entries: export.entries()
                    .map(|entry| extract_export_entry(&entry))
                    .collect(),
            }
        },
        None => ExportInfo::default(),
    }
}

/// Extract information from a single export entry
fn extract_export_entry(entry: &Entry) -> ExportEntryInfo {
    let forward_info = entry.forward_info().map(|fwd| ForwardInformation {
        library: Some(fwd.library),
    });

    ExportEntryInfo {
        name: Some(entry.name()),
        is_extern: Some(entry.is_extern()),
        forward_information: forward_info,
    }
}
