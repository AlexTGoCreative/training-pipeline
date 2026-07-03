//! IMAGE_DOS_HEADER raw parser.

use crate::types::pe::dos_header::DosHeaderInfo;
use super::primitives::{u16_le, u32_le};

/// Parse IMAGE_DOS_HEADER from the start of `data`.
///
/// Reads as many fields as the file will allow; fields whose byte range
/// extends past EOF are left as `None`.
pub fn parse_dos_header(data: &[u8]) -> DosHeaderInfo {
    DosHeaderInfo {
        used_bytes_in_last_page:    u16_le(data, 0x02),
        file_size_in_pages:         u16_le(data, 0x04),
        numberof_relocation:        u16_le(data, 0x06),
        header_size_in_paragraphs:  u16_le(data, 0x08),
        minimum_extra_paragraphs:   u16_le(data, 0x0a),
        maximum_extra_paragraphs:   u16_le(data, 0x0c),
        initial_relative_ss:        u16_le(data, 0x0e),
        initial_sp:                 u16_le(data, 0x10),
        checksum:                   u16_le(data, 0x12),
        initial_ip:                 u16_le(data, 0x14),
        initial_relative_cs:        u16_le(data, 0x16),
        addressof_relocation_table: u16_le(data, 0x18),
        overlay_number:             u16_le(data, 0x1a),
        addressof_new_exeheader: u32_le(data, 0x3c),
    }
}
