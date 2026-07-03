//! Raw import table parser.
//!
//! Walks `IMAGE_IMPORT_DESCRIPTOR` (DataDirectory[1]) and resolves each
//! descriptor's thunk arrays + name strings directly from the byte slice.
//!
//! Handles both PE32 (4-byte thunks) and PE32+ (8-byte thunks).
//! Ordinal-only imports (high bit set in the thunk value) are captured with
//! `name = None`.

use crate::types::pe::imports::{ImportInfo, ImportEntryInfo};
use crate::types::pe::sections::SectionInfo;
use super::primitives::{u32_le, u64_le};
use super::rva::{rva_to_file_offset, read_cstr};

/// Maximum number of import descriptors / entries we'll walk to avoid
/// pathological or corrupt input running forever.
const MAX_DESCRIPTORS: usize = 4096;
const MAX_ENTRIES:     usize = 65536;

// ── IMAGE_IMPORT_DESCRIPTOR layout (20 bytes) ─────────────────────────────────
//   +0x00  OriginalFirstThunk / Characteristics  u32
//   +0x04  TimeDateStamp                         u32
//   +0x08  ForwarderChain                        u32
//   +0x0c  Name                                  u32  (RVA)
//   +0x10  FirstThunk                            u32  (RVA to IAT)

/// Parse the import directory starting at `import_dir_rva`.
///
/// `is64` controls whether thunks are 4 or 8 bytes wide.
pub fn parse_imports(
    data: &[u8],
    import_dir_rva: u32,
    sections: &[SectionInfo],
    is64: bool,
) -> Vec<ImportInfo> {
    let dir_off = match rva_to_file_offset(import_dir_rva, sections) {
        Some(o) => o,
        None    => return Vec::new(),
    };

    let mut imports = Vec::new();

    for i in 0..MAX_DESCRIPTORS {
        let base = dir_off + i * 20;

        // All-zero descriptor = end of table
        let oft  = match u32_le(data, base)        { Some(v) => v, None => break };
        let ts   = u32_le(data, base + 0x04);
        let name_rva = match u32_le(data, base + 0x0c) { Some(v) => v, None => break };
        let iat_rva  = match u32_le(data, base + 0x10)  { Some(v) => v, None => break };

        // Null descriptor — end sentinel reached
        if name_rva == 0 && iat_rva == 0 {
            break;
        }

        // DLL name
        let dll_name = rva_to_file_offset(name_rva, sections)
            .map(|o| {
                let bytes = read_cstr(data, o);
                (!bytes.is_empty()).then(|| String::from_utf8_lossy(bytes).into_owned())
            })
            .flatten();

        // Use OriginalFirstThunk; fall back to FirstThunk (bound imports)
        let thunk_rva = if oft != 0 { oft } else { iat_rva };
        let entries   = parse_thunks(data, thunk_rva, iat_rva, sections, is64);

        imports.push(ImportInfo {
            name:          dll_name,
            timedatestamp: ts,
            entries,
        });
    }

    imports
}

// ── Thunk walker ──────────────────────────────────────────────────────────────

fn parse_thunks(
    data: &[u8],
    thunk_rva: u32,
    _iat_rva:  u32,
    sections:  &[SectionInfo],
    is64:      bool,
) -> Vec<ImportEntryInfo> {
    let thunk_off = match rva_to_file_offset(thunk_rva, sections) {
        Some(o) => o,
        None    => return Vec::new(),
    };

    let mut entries = Vec::new();
    let thunk_size  = if is64 { 8usize } else { 4 };

    for i in 0..MAX_ENTRIES {
        let t_off = thunk_off + i * thunk_size;

        // Read raw thunk value
        let thunk_val: u64 = if is64 {
            match u64_le(data, t_off) { Some(v) => v, None => break }
        } else {
            match u32_le(data, t_off) { Some(v) => v as u64, None => break }
        };

        // Null thunk = end of table
        if thunk_val == 0 {
            break;
        }

        // High bit set → import by ordinal
        let ordinal_bit = if is64 { 1u64 << 63 } else { 1u64 << 31 };
        if thunk_val & ordinal_bit != 0 {
            entries.push(ImportEntryInfo {
                name:      None,
                is_ordinal:Some(true),
            });
        } else {
            // Thunk value is an RVA to IMAGE_IMPORT_BY_NAME { Hint: u16, Name: CStr }
            let ibn_rva = thunk_val as u32;
            let name = match rva_to_file_offset(ibn_rva, sections) {
                Some(o) => {
                    let bytes = read_cstr(data, o + 2);
                    (!bytes.is_empty()).then(|| String::from_utf8_lossy(bytes).into_owned())
                }
                None => None,
            };
            entries.push(ImportEntryInfo {
                name,
                is_ordinal:Some(false),
            });
        }
    }

    entries
}
