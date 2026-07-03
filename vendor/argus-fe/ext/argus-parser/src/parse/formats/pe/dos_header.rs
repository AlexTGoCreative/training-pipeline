//! DOS header extraction module
//! 
//! Extracts PE DOS header information.

use lief::pe::Binary;
use crate::types::pe::dos_header::DosHeaderInfo;
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Extract DOS header information from a PE binary
/// 
/// Returns DOS header with default values for any fields that fail to extract.
pub fn extract_dos_header(pe: &Binary, error_collector: &mut ErrorCollector) -> DosHeaderInfo {
    let dos_header = collect_component_part(BinaryComponent::PEDosHeader, error_collector, || {
        Some(pe.dos_header())
    });
    
    let dos_header = match dos_header {
        Some(h) => h,
        None => return DosHeaderInfo::default(),
    };
    
    let mut dos_info = DosHeaderInfo::default();
    
    // Extract fields
    dos_info.used_bytes_in_last_page = Some(dos_header.used_bytes_in_last_page());
    dos_info.file_size_in_pages = Some(dos_header.file_size_in_pages());
    dos_info.numberof_relocation = Some(dos_header.numberof_relocation());
    dos_info.header_size_in_paragraphs = Some(dos_header.header_size_in_paragraphs());
    dos_info.minimum_extra_paragraphs = Some(dos_header.minimum_extra_paragraphs());
    dos_info.maximum_extra_paragraphs = Some(dos_header.maximum_extra_paragraphs());
    dos_info.initial_relative_ss = Some(dos_header.initial_relative_ss());
    dos_info.initial_sp = Some(dos_header.initial_sp());
    dos_info.checksum = Some(dos_header.checksum());
    dos_info.initial_ip = Some(dos_header.initial_ip());
    dos_info.initial_relative_cs = Some(dos_header.initial_relative_cs());
    dos_info.addressof_relocation_table = Some(dos_header.addressof_relocation_table());
    dos_info.overlay_number = Some(dos_header.overlay_number());
    dos_info.addressof_new_exeheader = Some(dos_header.addressof_new_exeheader());
    
    dos_info
}
