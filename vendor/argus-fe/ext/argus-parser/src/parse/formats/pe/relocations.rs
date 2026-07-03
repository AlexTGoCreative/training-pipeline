//! Relocation extraction from PE binaries

use lief::pe::Binary as PEBinary;
use lief::pe::relocation::{Relocation, Entry, BaseType};
use crate::types::pe::relocations::{RelocationInfo, RelocationEntryInfo};
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Convert BaseType enum to string representation
fn base_type_to_string(base_type: BaseType) -> &'static str {
    match base_type {
        BaseType::ABS => "ABS",
        BaseType::HIGH => "HIGH",
        BaseType::LOW => "LOW",
        BaseType::HIGHLOW => "HIGHLOW",
        BaseType::HIGHADJ => "HIGHADJ",
        BaseType::MIPS_JMPADDR => "MIPS_JMPADDR",
        BaseType::ARM_MOV32 => "ARM_MOV32",
        BaseType::RISCV_HI20 => "RISCV_HI20",
        BaseType::SECTION => "SECTION",
        BaseType::THUMB_MOV32 => "THUMB_MOV32",
        BaseType::RISCV_LOW12I => "RISCV_LOW12I",
        BaseType::RISCV_LOW12S => "RISCV_LOW12S",
        BaseType::LOONARCH_MARK_LA => "LOONARCH_MARK_LA",
        BaseType::MIPS_JMPADDR16 => "MIPS_JMPADDR16",
        BaseType::DIR64 => "DIR64",
        BaseType::HIGH3ADJ => "HIGH3ADJ",
        BaseType::UNKNOWN(_) => "UNKNOWN",
    }
}

/// Extract all relocations from the PE binary
pub fn extract_relocations(pe: &PEBinary, error_collector: &mut ErrorCollector) -> Vec<RelocationInfo> {
    let relocations_result = collect_component_part(BinaryComponent::PERelocations, error_collector, || Some(pe.relocations()));
    
    match relocations_result {
        Some(relocations_iter) => relocations_iter
            .map(|relocation| extract_single_relocation(&relocation))
            .collect(),
        None => Vec::new(),
    }
}

/// Extract a single relocation block and all its entries
fn extract_single_relocation(relocation: &Relocation) -> RelocationInfo {
    RelocationInfo {
        block_size: Some(relocation.block_size()),
        entries: relocation.entries()
            .map(|entry| extract_single_relocation_entry(&entry))
            .collect(),
    }
}

/// Extract information from a single relocation entry
fn extract_single_relocation_entry(entry: &Entry) -> RelocationEntryInfo {
    RelocationEntryInfo {
        reloc_type: Some(base_type_to_string(entry.get_type())),
    }
}