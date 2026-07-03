//! Raw delay-import table parser.
//!
//! Walks `IMAGE_DELAYLOAD_DESCRIPTOR` (DataDirectory[13]) and resolves thunk
//! arrays the same way the regular import parser does.
//!
//! Handles both PE32 (4-byte thunks) and PE32+ (8-byte thunks).

use crate::types::pe::delay_imports::{DelayImportInfo, DelayImportEntryInfo};
use crate::types::pe::sections::SectionInfo;
use super::primitives::{u32_le, u64_le};
use super::rva::{rva_to_file_offset, read_cstr};

/// Maximum descriptors / entries to walk.
const MAX_DESCRIPTORS: usize = 4096;
const MAX_ENTRIES:     usize = 65536;

// ── IMAGE_DELAYLOAD_DESCRIPTOR layout (32 bytes) ──────────────────────────────
//   +0x00  Attributes           u32  (1 = RVA-based, 0 = VA-based old style)
//   +0x04  DllNameRVA           u32
//   +0x08  ModuleHandleRVA      u32
//   +0x0c  ImportAddressTableRVA u32
//   +0x10  ImportNameTableRVA   u32
//   +0x14  BoundImportTableRVA  u32
//   +0x18  UnloadInformationTableRVA u32
//   +0x1c  TimeDateStamp        u32

/// Parse the delay-import directory starting at `delay_dir_rva`.
pub fn parse_delay_imports(
    data: &[u8],
    delay_dir_rva: u32,
    sections:      &[SectionInfo],
    is64:          bool,
) -> Vec<DelayImportInfo> {
    let dir_off = match rva_to_file_offset(delay_dir_rva, sections) {
        Some(o) => o,
        None    => return Vec::new(),
    };

    let mut result = Vec::new();

    for i in 0..MAX_DESCRIPTORS {
        let base = dir_off + i * 32;

        let attr        = match u32_le(data, base)        { Some(v) => v, None => break };
        let name_rva    = match u32_le(data, base + 0x04) { Some(v) => v, None => break };
        let iat_rva     = match u32_le(data, base + 0x0c) { Some(v) => v, None => break };
        let int_rva     = match u32_le(data, base + 0x10) { Some(v) => v, None => break };
        let uit_rva     = u32_le(data, base + 0x18);
        let timestamp   = u32_le(data, base + 0x1c);

        // All-zero descriptor = end sentinel
        if name_rva == 0 && iat_rva == 0 {
            break;
        }

        let dll_name = rva_to_file_offset(name_rva, sections)
            .map(|o| {
                let bytes = read_cstr(data, o);
                (!bytes.is_empty()).then(|| String::from_utf8_lossy(bytes).into_owned())
            })
            .flatten();

        // Walk thunks from the import name table (INT) / IAT
        let entries = parse_delay_thunks(data, int_rva, iat_rva, sections, is64);

        result.push(DelayImportInfo {
            name:              dll_name,
            attribute:         Some(attr),
            unload_info_table: uit_rva,
            timestamp,
            entries,
        });
    }

    result
}

// ── Thunk walker ──────────────────────────────────────────────────────────────

fn parse_delay_thunks(
    data:      &[u8],
    int_rva:   u32,
    _iat_rva:  u32,
    sections:  &[SectionInfo],
    is64:      bool,
) -> Vec<DelayImportEntryInfo> {
    let int_off = match rva_to_file_offset(int_rva, sections) {
        Some(o) => o,
        None    => return Vec::new(),
    };

    let mut entries    = Vec::new();
    let thunk_size     = if is64 { 8usize } else { 4 };
    let ordinal_bit: u64 = if is64 { 1 << 63 } else { 1 << 31 };

    for i in 0..MAX_ENTRIES {
        let t_off = int_off + i * thunk_size;

        let thunk_val: u64 = if is64 {
            match u64_le(data, t_off) { Some(v) => v, None => break }
        } else {
            match u32_le(data, t_off) { Some(v) => v as u64, None => break }
        };

        if thunk_val == 0 {
            break;
        }

        if thunk_val & ordinal_bit != 0 {
            entries.push(DelayImportEntryInfo {
                name:       None,
                is_ordinal: Some(true),
            });
        } else {
            let ibn_rva = thunk_val as u32;
            let name = match rva_to_file_offset(ibn_rva, sections) {
                Some(o) => {
                    let bytes = read_cstr(data, o + 2);
                    (!bytes.is_empty()).then(|| String::from_utf8_lossy(bytes).into_owned())
                }
                None => None,
            };
            entries.push(DelayImportEntryInfo {
                name,
                is_ordinal: Some(false),
            });
        }
    }

    entries
}
