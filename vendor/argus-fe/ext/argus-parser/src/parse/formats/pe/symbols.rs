//! Symbol extraction from PE binaries

use lief::pe::Binary as PEBinary;
use lief::coff::Symbol;
use lief::coff::symbol::StorageClass;
use lief::generic::Symbol as GenericSymbol;
use crate::types::pe::symbols::SymbolInfo;
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Extract all COFF symbols from the PE binary
pub fn extract_symbols(pe: &PEBinary, error_collector: &mut ErrorCollector) -> Vec<SymbolInfo> {
    let symbols_result = collect_component_part(BinaryComponent::PESymbols, error_collector, || Some(pe.symbols()));
    
    match symbols_result {
        Some(symbols_iter) => symbols_iter
            .map(|symbol| extract_single_symbol(&symbol))
            .collect(),
        None => Vec::new(),
    }
}

/// Extract information from a single COFF symbol
fn extract_single_symbol(symbol: &Symbol) -> SymbolInfo {
    let storage_class_str = storage_class_to_str(symbol.storage_class());
    
    // In COFF, type is stored as: high 4 bits = complex type, low 4 bits = base type
    let base_type_value: u32 = symbol.base_type().into();
    let complex_type_value: u32 = symbol.complex_type().into();
    let combined_type = ((complex_type_value << 4) | base_type_value) as u16;
    
    SymbolInfo {
        name: Some(GenericSymbol::name(symbol)),
        value: Some(GenericSymbol::value(symbol)),
        section_number: Some(symbol.section_idx()),
        r#type: Some(combined_type),
        storage_class: Some(storage_class_str),
        number_of_aux_symbols: Some(symbol.auxiliary_symbols().count() as u8),
    }
}

/// Convert StorageClass enum to string slice
fn storage_class_to_str(storage_class: StorageClass) -> &'static str {
    match storage_class {
        StorageClass::INVALID => "INVALID",
        StorageClass::END_OF_FUNCTION => "END_OF_FUNCTION",
        StorageClass::NONE => "NONE",
        StorageClass::AUTOMATIC => "AUTOMATIC",
        StorageClass::EXTERNAL => "EXTERNAL",
        StorageClass::STATIC => "STATIC",
        StorageClass::REGISTER => "REGISTER",
        StorageClass::EXTERNAL_DEF => "EXTERNAL_DEF",
        StorageClass::LABEL => "LABEL",
        StorageClass::UNDEFINED_LABEL => "UNDEFINED_LABEL",
        StorageClass::MEMBER_OF_STRUCT => "MEMBER_OF_STRUCT",
        StorageClass::ARGUMENT => "ARGUMENT",
        StorageClass::STRUCT_TAG => "STRUCT_TAG",
        StorageClass::MEMBER_OF_UNION => "MEMBER_OF_UNION",
        StorageClass::UNION_TAG => "UNION_TAG",
        StorageClass::TYPE_DEFINITION => "TYPE_DEFINITION",
        StorageClass::UNDEFINED_STATIC => "UNDEFINED_STATIC",
        StorageClass::ENUM_TAG => "ENUM_TAG",
        StorageClass::MEMBER_OF_ENUM => "MEMBER_OF_ENUM",
        StorageClass::REGISTER_PARAM => "REGISTER_PARAM",
        StorageClass::BIT_FIELD => "BIT_FIELD",
        StorageClass::BLOCK => "BLOCK",
        StorageClass::FUNCTION => "FUNCTION",
        StorageClass::END_OF_STRUCT => "END_OF_STRUCT",
        StorageClass::FILE => "FILE",
        StorageClass::SECTION => "SECTION",
        StorageClass::WEAK_EXTERNAL => "WEAK_EXTERNAL",
        StorageClass::CLR_TOKEN => "CLR_TOKEN",
        StorageClass::UNKNOWN(_) => "UNKNOWN",
    }
}