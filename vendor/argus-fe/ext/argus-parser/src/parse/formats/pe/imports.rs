//! Import extraction from PE binaries

use lief::pe::Binary as PEBinary;
use lief::pe::import::ImportEntry;
use lief::pe::Import;
use lief::generic::Symbol;
use crate::types::pe::imports::{ImportInfo, ImportEntryInfo};
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Extract all imports from the PE binary
pub fn extract_imports(pe: &PEBinary, error_collector: &mut ErrorCollector) -> Vec<ImportInfo> {
    let imports_result = collect_component_part(BinaryComponent::PEImports, error_collector, || Some(pe.imports()));
    
    match imports_result {
        Some(imports_iter) => imports_iter
            .map(|import| extract_single_import(&import))
            .collect(),
        None => Vec::new(),
    }
}

/// Extract a single library import and all its associated functions (entries)
fn extract_single_import(import: &Import) -> ImportInfo {
    ImportInfo {
        name: Some(import.name()),
        timedatestamp: Some(import.timedatestamp()),
        // We use another map/collect here to handle the entries for this specific DLL
        entries: import.entries()
            .map(|entry| extract_single_import_entry(&entry))
            .collect(),
    }
}

/// Extract information from a single function entry within an import
fn extract_single_import_entry(entry: &ImportEntry) -> ImportEntryInfo {
    ImportEntryInfo {
        name: Some(entry.name()),
        is_ordinal: Some(entry.is_ordinal()),
    }
}
