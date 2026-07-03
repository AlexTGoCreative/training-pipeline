//! IMAGE_FILE_HEADER raw parser and characteristics flag table.

use crate::types::pe::header::HeaderInfo;
use super::primitives::{u16_le, u32_le};

// ── Characteristics flags ─────────────────────────────────────────────────────

pub mod file_chars {
    pub const RELOCS_STRIPPED:         u32 = 0x0001;
    pub const EXECUTABLE_IMAGE:        u32 = 0x0002;
    pub const LINE_NUMS_STRIPPED:      u32 = 0x0004;
    pub const LOCAL_SYMS_STRIPPED:     u32 = 0x0008;
    pub const AGGRESSIVE_WS_TRIM:      u32 = 0x0010;
    pub const LARGE_ADDRESS_AWARE:     u32 = 0x0020;
    pub const BYTES_REVERSED_LO:       u32 = 0x0080;
    pub const NEED_32BIT_MACHINE:      u32 = 0x0100;
    pub const DEBUG_STRIPPED:          u32 = 0x0200;
    pub const REMOVABLE_RUN_FROM_SWAP: u32 = 0x0400;
    pub const NET_RUN_FROM_SWAP:       u32 = 0x0800;
    pub const SYSTEM:                  u32 = 0x1000;
    pub const DLL:                     u32 = 0x2000;
    pub const UP_SYSTEM_ONLY:          u32 = 0x4000;
    pub const BYTES_REVERSED_HI:       u32 = 0x8000;
}

const FILE_CHAR_TABLE: &[(u32, &str)] = &[
    (file_chars::RELOCS_STRIPPED,         "RELOCS_STRIPPED"),
    (file_chars::EXECUTABLE_IMAGE,        "EXECUTABLE_IMAGE"),
    (file_chars::LINE_NUMS_STRIPPED,      "LINE_NUMS_STRIPPED"),
    (file_chars::LOCAL_SYMS_STRIPPED,     "LOCAL_SYMS_STRIPPED"),
    (file_chars::AGGRESSIVE_WS_TRIM,      "AGGRESSIVE_WS_TRIM"),
    (file_chars::LARGE_ADDRESS_AWARE,     "LARGE_ADDRESS_AWARE"),
    (file_chars::BYTES_REVERSED_LO,       "BYTES_REVERSED_LO"),
    (file_chars::NEED_32BIT_MACHINE,      "NEED_32BIT_MACHINE"),
    (file_chars::DEBUG_STRIPPED,          "DEBUG_STRIPPED"),
    (file_chars::REMOVABLE_RUN_FROM_SWAP, "REMOVABLE_RUN_FROM_SWAP"),
    (file_chars::NET_RUN_FROM_SWAP,       "NET_RUN_FROM_SWAP"),
    (file_chars::SYSTEM,                  "SYSTEM"),
    (file_chars::DLL,                     "DLL"),
    (file_chars::UP_SYSTEM_ONLY,          "UP_SYSTEM_ONLY"),
    (file_chars::BYTES_REVERSED_HI,       "BYTES_REVERSED_HI"),
];

pub fn file_char_list(raw: u32) -> Vec<&'static str> {
    FILE_CHAR_TABLE.iter()
        .filter(|(f, _)| raw & f != 0)
        .map(|(_, n)| *n)
        .collect()
}

// ── Parser ────────────────────────────────────────────────────────────────────

/// Parse IMAGE_FILE_HEADER at `fh_off` (i.e. `e_lfanew + 4`).
pub fn parse_file_header(data: &[u8], fh_off: usize) -> HeaderInfo {
    let machine_raw = u16_le(data, fh_off).unwrap_or(0);
    let chars_raw   = u16_le(data, fh_off + 0x12).unwrap_or(0) as u32;

    HeaderInfo {
        machine:                 Some(machine_raw as u32),
        number_of_sections:      u16_le(data, fh_off + 0x02),
        time_date_stamp:         u32_le(data, fh_off + 0x04),
        pointer_to_symbol_table: u32_le(data, fh_off + 0x08),
        number_of_symbols:       u32_le(data, fh_off + 0x0c),
        size_of_optional_header: u16_le(data, fh_off + 0x10),
        characteristics:         Some(chars_raw),
        characteristics_list:    file_char_list(chars_raw),
    }
}
