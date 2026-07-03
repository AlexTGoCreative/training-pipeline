//! PE header extraction module
//! 
//! Extracts PE header information (IMAGE_FILE_HEADER).

use lief::pe::Binary;
use lief::pe::headers::Characteristics;
use crate::types::pe::header::HeaderInfo;
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Mapping of characteristic flags to string names
const CHARACTERISTIC_FLAGS: &[(Characteristics, &str)] = &[
    (Characteristics::RELOCS_STRIPPED, "RELOCS_STRIPPED"),
    (Characteristics::EXECUTABLE_IMAGE, "EXECUTABLE_IMAGE"),
    (Characteristics::LINE_NUMS_STRIPPED, "LINE_NUMS_STRIPPED"),
    (Characteristics::LOCAL_SYMS_STRIPPED, "LOCAL_SYMS_STRIPPED"),
    (Characteristics::AGGRESSIVE_WS_TRIM, "AGGRESSIVE_WS_TRIM"),
    (Characteristics::LARGE_ADDRESS_AWARE, "LARGE_ADDRESS_AWARE"),
    (Characteristics::BYTES_REVERSED_LO, "BYTES_REVERSED_LO"),
    (Characteristics::NEED_32BIT_MACHINE, "NEED_32BIT_MACHINE"),
    (Characteristics::DEBUG_STRIPPED, "DEBUG_STRIPPED"),
    (Characteristics::REMOVABLE_RUN_FROM_SWAP, "REMOVABLE_RUN_FROM_SWAP"),
    (Characteristics::NET_RUN_FROM_SWAP, "NET_RUN_FROM_SWAP"),
    (Characteristics::SYSTEM, "SYSTEM"),
    (Characteristics::DLL, "DLL"),
    (Characteristics::UP_SYSTEM_ONLY, "UP_SYSTEM_ONLY"),
    (Characteristics::BYTES_REVERSED_HI, "BYTES_REVERSED_HI"),
];

/// Extract PE header information from a PE binary
/// 
/// Returns header with default values for any fields that fail to extract.
pub fn extract_header(pe: &Binary, error_collector: &mut ErrorCollector) -> HeaderInfo {
    let header = collect_component_part(BinaryComponent::PEHeader, error_collector, || {
        Some(pe.header())
    });
    
    let header = match header {
        Some(h) => h,
        None => return HeaderInfo::default(),
    };
    
    let mut header_info = HeaderInfo::default();
    
    // Extract basic header fields
    header_info.machine = Some(u32::from(header.machine()));
    header_info.number_of_sections = Some(header.nb_sections());
    header_info.time_date_stamp = Some(header.time_date_stamp());
    header_info.pointer_to_symbol_table = Some(header.pointerto_symbol_table());
    header_info.number_of_symbols = Some(header.numberof_symbols());
    header_info.size_of_optional_header = Some(header.sizeof_optional_header());
    
    // Convert Characteristics bitflags to u32
    let chars = header.characteristics();
    header_info.characteristics = Some(u32::from(chars));
    
    // Extract characteristics list by filtering set flags
    let mut char_list = Vec::with_capacity(5);
    for (flag, name) in CHARACTERISTIC_FLAGS.iter() {
        if chars.contains(*flag) {
            char_list.push(*name);
        }
    }
    header_info.characteristics_list = char_list;
    
    header_info
}
