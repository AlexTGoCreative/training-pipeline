//! Rich Header extraction module
//! 
//! Extracts Rich Header information from PE binaries.
//! The Rich Header is an undocumented structure added by Microsoft linkers.

use lief::pe::Binary;
use crate::types::pe::rich_header::{RichHeaderInfo, RichHeaderEntry};
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Extract Rich Header information from a PE binary
/// 
/// Returns Rich Header with default values if not present.
pub fn extract_rich_header(pe: &Binary, error_collector: &mut ErrorCollector) -> RichHeaderInfo {
    let rich = collect_component_part(BinaryComponent::PERichHeader, error_collector, || {
        pe.rich_header()
    });
    
    match rich {
        Some(rich) => {
            RichHeaderInfo {
                entries: rich.entries()
                    .map(|entry| extract_rich_entry(&entry))
                    .collect(),
            }
        },
        None => RichHeaderInfo::default(),
    }
}

/// Extract information from a single Rich Header entry
fn extract_rich_entry(entry: &lief::pe::RichEntry) -> RichHeaderEntry {
    RichHeaderEntry {
        id: Some(entry.id()),
        build_id: Some(entry.build_id()),
        count: Some(entry.count()),
    }
}
