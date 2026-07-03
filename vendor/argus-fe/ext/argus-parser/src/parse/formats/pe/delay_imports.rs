//! Delay import extraction from PE binaries

use lief::pe::Binary as PEBinary;
use lief::pe::delay_import::{DelayImport, DelayImportEntry};
use lief::generic::Symbol;
use crate::types::pe::delay_imports::{DelayImportInfo, DelayImportEntryInfo};
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Extract all delay imports from the PE binary
pub fn extract_delay_imports(pe: &PEBinary, error_collector: &mut ErrorCollector) -> Vec<DelayImportInfo> {
    let delay_imports_result = collect_component_part(BinaryComponent::PEDelayImports, error_collector, || Some(pe.delay_imports()));
    
    match delay_imports_result {
        Some(delay_imports_iter) => delay_imports_iter
            .map(|delay_import| extract_single_delay_import(&delay_import))
            .collect(),
        None => Vec::new(),
    }
}

/// Extract a single delayed library import and all its entries
fn extract_single_delay_import(delay_import: &DelayImport) -> DelayImportInfo {
    DelayImportInfo {
        name: Some(delay_import.name()),
        attribute: Some(delay_import.attribute()),
        unload_info_table: Some(delay_import.uiat()),
        timestamp: Some(delay_import.timestamp()),
        entries: delay_import.entries()
            .map(|entry| extract_single_delay_import_entry(&entry))
            .collect(),
    }
}

/// Extract information from a single function entry within a delayed import
fn extract_single_delay_import_entry(entry: &DelayImportEntry) -> DelayImportEntryInfo {
    DelayImportEntryInfo {
        name: Some(entry.name()),
        is_ordinal: Some(entry.is_ordinal()),
    }
}
