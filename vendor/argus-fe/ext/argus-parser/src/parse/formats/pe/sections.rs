//! PE sections extraction module
//! 
//! Extracts information about PE sections including permissions, sizes, and characteristics.

use lief::pe::Binary;
use lief::generic::Section as GenericSection;
use crate::types::pe::sections::SectionInfo;
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Extract all sections from a PE binary
pub fn extract_sections(pe: &Binary, error_collector: &mut ErrorCollector) -> Vec<SectionInfo> {
    let sections_result = collect_component_part(BinaryComponent::PESections, error_collector, || Some(pe.sections()));
    
    match sections_result {
        Some(sections_iter) => sections_iter
            .map(|section| extract_single_section(&section))
            .collect(),
        None => Vec::new(),
    }
}

/// Extract information from a single PE section
fn extract_single_section(section: &lief::pe::Section) -> SectionInfo {
    let characteristics = section.characteristics();

    SectionInfo {
        name: Some(section.name()),
        virtual_address: Some(section.virtual_address()),
        virtual_size: Some(section.virtual_size()),
        pointerto_raw_data: Some(section.pointerto_raw_data()),
        sizeof_raw_data: Some(section.sizeof_raw_data()),
        numberof_relocations: Some(section.numberof_relocations()),
        numberof_line_numbers: Some(section.numberof_line_numbers()),
        characteristics_list: parse_characteristics(characteristics),
    }
}

/// Parse section characteristics flags into human-readable strings
/// 
/// Pre-allocates Vec capacity to avoid reallocations. Typical sections have 3-5 flags.
/// Returns static string references to avoid allocations.
fn parse_characteristics(flags: lief::pe::section::Characteristics) -> Vec<&'static str> {
    use lief::pe::section::Characteristics;
    
    // Pre-allocate capacity for typical number of flags (3-5)
    let mut result = Vec::with_capacity(5);
    
    // Memory permissions (most common)
    if flags.contains(Characteristics::MEM_READ) {
        result.push(characteristic_names::MEM_READ);
    }
    if flags.contains(Characteristics::MEM_WRITE) {
        result.push(characteristic_names::MEM_WRITE);
    }
    if flags.contains(Characteristics::MEM_EXECUTE) {
        result.push(characteristic_names::MEM_EXECUTE);
    }
    
    // Content type flags
    if flags.contains(Characteristics::CNT_CODE) {
        result.push(characteristic_names::CNT_CODE);
    }
    if flags.contains(Characteristics::CNT_INITIALIZED_DATA) {
        result.push(characteristic_names::CNT_INITIALIZED_DATA);
    }
    if flags.contains(Characteristics::CNT_UNINITIALIZED_DATA) {
        result.push(characteristic_names::CNT_UNINITIALIZED_DATA);
    }
    
    // Memory properties
    if flags.contains(Characteristics::MEM_DISCARDABLE) {
        result.push(characteristic_names::MEM_DISCARDABLE);
    }
    if flags.contains(Characteristics::MEM_NOT_CACHED) {
        result.push(characteristic_names::MEM_NOT_CACHED);
    }
    if flags.contains(Characteristics::MEM_NOT_PAGED) {
        result.push(characteristic_names::MEM_NOT_PAGED);
    }
    if flags.contains(Characteristics::MEM_SHARED) {
        result.push(characteristic_names::MEM_SHARED);
    }
    
    // Alignment flags (less common, but check major ones)
    if flags.contains(Characteristics::ALIGN_1BYTES) {
        result.push(characteristic_names::ALIGN_1BYTES);
    }
    if flags.contains(Characteristics::ALIGN_16BYTES) {
        result.push(characteristic_names::ALIGN_16BYTES);
    }
    if flags.contains(Characteristics::ALIGN_4096BYTES) {
        result.push(characteristic_names::ALIGN_4096BYTES);
    }
    
    // Linker flags
    if flags.contains(Characteristics::LNK_COMDAT) {
        result.push(characteristic_names::LNK_COMDAT);
    }
    if flags.contains(Characteristics::LNK_REMOVE) {
        result.push(characteristic_names::LNK_REMOVE);
    }
    if flags.contains(Characteristics::LNK_INFO) {
        result.push(characteristic_names::LNK_INFO);
    }
    
    result
}

/// Section characteristic flag name constants for efficient string reuse
mod characteristic_names {
    pub const MEM_READ: &str = "MEM_READ";
    pub const MEM_WRITE: &str = "MEM_WRITE";
    pub const MEM_EXECUTE: &str = "MEM_EXECUTE";
    pub const CNT_CODE: &str = "CNT_CODE";
    pub const CNT_INITIALIZED_DATA: &str = "CNT_INITIALIZED_DATA";
    pub const CNT_UNINITIALIZED_DATA: &str = "CNT_UNINITIALIZED_DATA";
    pub const MEM_DISCARDABLE: &str = "MEM_DISCARDABLE";
    pub const MEM_NOT_CACHED: &str = "MEM_NOT_CACHED";
    pub const MEM_NOT_PAGED: &str = "MEM_NOT_PAGED";
    pub const MEM_SHARED: &str = "MEM_SHARED";
    pub const ALIGN_1BYTES: &str = "ALIGN_1BYTES";
    pub const ALIGN_16BYTES: &str = "ALIGN_16BYTES";
    pub const ALIGN_4096BYTES: &str = "ALIGN_4096BYTES";
    pub const LNK_COMDAT: &str = "LNK_COMDAT";
    pub const LNK_REMOVE: &str = "LNK_REMOVE";
    pub const LNK_INFO: &str = "LNK_INFO";
}
