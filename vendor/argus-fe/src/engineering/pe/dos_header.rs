//! DOS header feature extraction for PE files
//!
//! Extracts features from the DOS header (IMAGE_DOS_HEADER).

use crate::extractor::FeatureVector;
use argus_parser::PEData;

/// Extract DOS header features from PE data
pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(6);
    let dos = &pe_data.dos_header;

    // Calculate DOS stub size
    let used_bytes = dos.used_bytes_in_last_page.unwrap_or(0);
    let last_page = if used_bytes > 0 { used_bytes } else { 512 };
    let file_size_pages = dos.file_size_in_pages.unwrap_or(0);
    let dos_stub_size = if file_size_pages > 0 {
        (file_size_pages as u32 - 1) * 512 + last_page as u32
    } else {
        0u32
    };

    let addressof_new_exeheader = dos.addressof_new_exeheader.unwrap_or(0);
    let checksum = dos.checksum.unwrap_or(0);

    // Calculate anomaly count (11 conditions)
    let numberof_relocation = dos.numberof_relocation.unwrap_or(0);
    let header_size_in_paragraphs = dos.header_size_in_paragraphs.unwrap_or(0);
    let minimum_extra_paragraphs = dos.minimum_extra_paragraphs.unwrap_or(0);
    let initial_relative_ss = dos.initial_relative_ss.unwrap_or(0);
    // (value or 0xB8) means if value is None or 0, use 0xB8
    let initial_sp = dos.initial_sp.filter(|&v| v != 0).unwrap_or(0xB8);
    let initial_ip = dos.initial_ip.unwrap_or(0);
    let initial_relative_cs = dos.initial_relative_cs.unwrap_or(0);
    // (value or 0x40) means if value is None or 0, use 0x40
    let addressof_relocation_table = dos.addressof_relocation_table.filter(|&v| v != 0).unwrap_or(0x40);
    let overlay_number = dos.overlay_number.unwrap_or(0);
    // (value or 0xFFFF) means if value is None or 0, use 0xFFFF
    let maximum_extra_paragraphs = dos.maximum_extra_paragraphs.filter(|&v| v != 0).unwrap_or(0xFFFF);

    let anomaly_count = [
        numberof_relocation != 0,
        header_size_in_paragraphs != 4,
        minimum_extra_paragraphs != 0,
        maximum_extra_paragraphs != 0xFFFF,
        initial_relative_ss != 0,
        initial_sp != 0xB8,
        checksum != 0,
        initial_ip != 0,
        initial_relative_cs != 0,
        addressof_relocation_table != 0x40,
        overlay_number != 0,
    ].iter().filter(|&&x| x).count();

    // Add features in ALPHABETICAL order
    features.push("dos_header.dos_header_info.addressof_new_exeheader", addressof_new_exeheader as f64);
    features.push("dos_header.dos_header_info.anomaly_count", anomaly_count as f64);
    features.push("dos_header.dos_header_info.checksum_nonzero", if checksum != 0 { 1.0 } else { 0.0 });
    features.push("dos_header.dos_header_info.max_extra_paragraphs_nondefault", 
        if dos.maximum_extra_paragraphs.map_or(true, |v| v != 0xFFFF) { 1.0 } else { 0.0 });
    features.push("dos_header.dos_header_info.stub_exceeds_pe_offset", if dos_stub_size > addressof_new_exeheader { 1.0 } else { 0.0 });
    features.push("dos_header.dos_header_info.stub_size", dos_stub_size as f64);

    features
}
