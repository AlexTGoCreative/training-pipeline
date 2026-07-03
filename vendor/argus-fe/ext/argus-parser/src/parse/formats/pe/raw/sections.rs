//! Section table raw parser.

use crate::types::pe::sections::SectionInfo;
use super::primitives::{u16_le, u32_le};

// ── Section characteristics flags ─────────────────────────────────────────────

mod sect_chars {
    pub const CNT_CODE:               u32 = 0x0000_0020;
    pub const CNT_INITIALIZED_DATA:   u32 = 0x0000_0040;
    pub const CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
    pub const LNK_INFO:               u32 = 0x0000_0200;
    pub const LNK_REMOVE:             u32 = 0x0000_0800;
    pub const LNK_COMDAT:             u32 = 0x0000_1000;
    pub const ALIGN_1BYTES:           u32 = 0x0010_0000;
    pub const ALIGN_16BYTES:          u32 = 0x0050_0000;
    pub const ALIGN_4096BYTES:        u32 = 0x00D0_0000;
    pub const MEM_DISCARDABLE:        u32 = 0x0200_0000;
    pub const MEM_NOT_CACHED:         u32 = 0x0400_0000;
    pub const MEM_NOT_PAGED:          u32 = 0x0800_0000;
    pub const MEM_SHARED:             u32 = 0x1000_0000;
    pub const MEM_EXECUTE:            u32 = 0x2000_0000;
    pub const MEM_READ:               u32 = 0x4000_0000;
    pub const MEM_WRITE:              u32 = 0x8000_0000;
}

const SECT_CHAR_TABLE: &[(u32, &str)] = &[
    (sect_chars::MEM_READ,               "MEM_READ"),
    (sect_chars::MEM_WRITE,              "MEM_WRITE"),
    (sect_chars::MEM_EXECUTE,            "MEM_EXECUTE"),
    (sect_chars::CNT_CODE,               "CNT_CODE"),
    (sect_chars::CNT_INITIALIZED_DATA,   "CNT_INITIALIZED_DATA"),
    (sect_chars::CNT_UNINITIALIZED_DATA, "CNT_UNINITIALIZED_DATA"),
    (sect_chars::MEM_DISCARDABLE,        "MEM_DISCARDABLE"),
    (sect_chars::MEM_NOT_CACHED,         "MEM_NOT_CACHED"),
    (sect_chars::MEM_NOT_PAGED,          "MEM_NOT_PAGED"),
    (sect_chars::MEM_SHARED,             "MEM_SHARED"),
    (sect_chars::ALIGN_1BYTES,           "ALIGN_1BYTES"),
    (sect_chars::ALIGN_16BYTES,          "ALIGN_16BYTES"),
    (sect_chars::ALIGN_4096BYTES,        "ALIGN_4096BYTES"),
    (sect_chars::LNK_COMDAT,             "LNK_COMDAT"),
    (sect_chars::LNK_REMOVE,             "LNK_REMOVE"),
    (sect_chars::LNK_INFO,               "LNK_INFO"),
];

fn sect_char_list(raw: u32) -> Vec<&'static str> {
    SECT_CHAR_TABLE.iter()
        .filter(|(f, _)| raw & f != 0)
        .map(|(_, n)| *n)
        .collect()
}

/// Maximum sections parsed in the lenient path to avoid pathological input.
pub const MAX_SECTIONS: usize = 500;

// ── Parser ────────────────────────────────────────────────────────────────────

/// Parse the section table starting at `sect_off`, reading up to `count`
/// entries (capped to `MAX_SECTIONS`).  Stops early if an entry would read
/// past EOF.  Each `IMAGE_SECTION_HEADER` is 40 bytes.
pub fn parse_sections(data: &[u8], sect_off: usize, count: usize) -> Vec<SectionInfo> {
    let effective = count.min(MAX_SECTIONS);
    let mut sections = Vec::with_capacity(effective);

    for i in 0..effective {
        let base = sect_off + i * 40;
        if base + 40 > data.len() {
            break;
        }

        // Name: 8 ASCII bytes, null-padded
        let name_bytes = &data[base..base + 8];
        let name = String::from_utf8_lossy(
            name_bytes.iter()
                .take_while(|&&b| b != 0)
                .copied()
                .collect::<Vec<u8>>()
                .as_slice(),
        ).to_string();

        let virtual_size    = u32_le(data, base + 0x08).unwrap_or(0);
        let virtual_address = u32_le(data, base + 0x0c).unwrap_or(0);
        let sizeof_raw_data = u32_le(data, base + 0x10).unwrap_or(0);
        let ptr_to_raw      = u32_le(data, base + 0x14).unwrap_or(0);
        let num_relocs      = u16_le(data, base + 0x20).unwrap_or(0);
        let num_lines       = u16_le(data, base + 0x22).unwrap_or(0);
        let chars_raw       = u32_le(data, base + 0x24).unwrap_or(0);

        sections.push(SectionInfo {
            name:                   Some(name),
            virtual_address:        Some(virtual_address as u64),
            virtual_size:           Some(virtual_size),
            pointerto_raw_data:     Some(ptr_to_raw),
            sizeof_raw_data:        Some(sizeof_raw_data),
            numberof_relocations:   Some(num_relocs),
            numberof_line_numbers:  Some(num_lines),
            characteristics_list:   sect_char_list(chars_raw),
        });
    }

    sections
}
