//! Raw export table parser.
//!
//! Reads `IMAGE_EXPORT_DIRECTORY` (DataDirectory[0]) and walks the three
//! parallel arrays (address table, name pointer table, ordinal table) to
//! build the list of exported symbols.
//!
//! Forwarded exports (where the export RVA falls inside the export directory
//! itself) are detected and the forward string (`DLLNAME.FuncName`) is split
//! into `library` + `function`.

use crate::types::pe::exports::{ExportInfo, ExportEntryInfo, ForwardInformation};
use crate::types::pe::sections::SectionInfo;
use super::primitives::{u16_le, u32_le};
use super::rva::{rva_to_file_offset, read_cstr};

// ── IMAGE_EXPORT_DIRECTORY layout (40 bytes) ─────────────────────────────────
//   +0x00  ExportFlags              u32
//   +0x04  TimeDateStamp            u32
//   +0x08  MajorVersion             u16
//   +0x0a  MinorVersion             u16
//   +0x0c  NameRVA                  u32
//   +0x10  OrdinalBase              u32
//   +0x14  AddressTableEntries      u32  (count)
//   +0x18  NumberOfNamePointers     u32  (count)
//   +0x1c  ExportAddressTableRVA    u32
//   +0x20  NamePointerRVA           u32
//   +0x24  OrdinalTableRVA          u32

const MAX_ENTRIES: usize = 65536;

/// Parse the export directory starting at `export_dir_rva`.
///
/// `export_dir_size` is used to detect forwarded exports (entries whose
/// RVA falls inside the export directory itself).
pub fn parse_exports(
    data: &[u8],
    export_dir_rva:  u32,
    export_dir_size: u32,
    sections: &[SectionInfo],
) -> ExportInfo {
    let dir_off = match rva_to_file_offset(export_dir_rva, sections) {
        Some(o) if o + 40 <= data.len() => o,
        _                               => return ExportInfo::default(),
    };

    let export_flags    = u32_le(data, dir_off);
    let timestamp       = u32_le(data, dir_off + 0x04);
    let major_version   = u16_le(data, dir_off + 0x08);
    let minor_version   = u16_le(data, dir_off + 0x0a);
    let name_rva        = u32_le(data, dir_off + 0x0c).unwrap_or(0);
    let ordinal_base    = u32_le(data, dir_off + 0x10).unwrap_or(1);
    let eat_cnt         = u32_le(data, dir_off + 0x14).unwrap_or(0) as usize;
    let name_cnt: usize        = u32_le(data, dir_off + 0x18).unwrap_or(0) as usize;
    let eat_rva         = u32_le(data, dir_off + 0x1c).unwrap_or(0);
    let name_ptr_rva    = u32_le(data, dir_off + 0x20).unwrap_or(0);
    let ord_table_rva   = u32_le(data, dir_off + 0x24).unwrap_or(0);

    let dll_name = rva_to_file_offset(name_rva, sections)
        .map(|o| {
            let bytes = read_cstr(data, o);
            (!bytes.is_empty()).then(|| String::from_utf8_lossy(bytes).into_owned())
        })
        .flatten();

    // Export address table (EAT): one u32 RVA per entry
    let eat_off = rva_to_file_offset(eat_rva, sections).unwrap_or(0);
    // Name pointer table: one u32 RVA per named export
    let npt_off = rva_to_file_offset(name_ptr_rva, sections).unwrap_or(0);
    // Ordinal table: one u16 per named export — index into EAT
    let ot_off  = rva_to_file_offset(ord_table_rva, sections).unwrap_or(0);

    // Build name→ordinal_index map from parallel name/ordinal tables
    let name_count = name_cnt.min(MAX_ENTRIES);
    let mut name_map: Vec<(String, u16)> = Vec::with_capacity(name_count);
    for i in 0..name_count {
        if let (Some(fn_rva), Some(ord_idx)) = (
            u32_le(data, npt_off + i * 4),
            u16_le(data, ot_off  + i * 2),
        ) {
            let name = rva_to_file_offset(fn_rva, sections)
                .and_then(|o| {
                    let bytes = read_cstr(data, o);
                    (!bytes.is_empty()).then(|| String::from_utf8_lossy(bytes).into_owned())
                })
                .unwrap_or_default();
            name_map.push((name, ord_idx));
        }
    }

    // Walk EAT and emit one entry per slot
    let forward_start = export_dir_rva;
    let forward_end   = export_dir_rva.saturating_add(export_dir_size);
    let eat_count     = eat_cnt.min(MAX_ENTRIES);
    let mut entries: Vec<ExportEntryInfo> = Vec::with_capacity(eat_count);

    for i in 0..eat_count {
        let addr_rva = match u32_le(data, eat_off + i * 4) {
            Some(v) => v,
            None    => break,
        };
        if addr_rva == 0 {
            // Empty slot
            continue;
        }

        // Find the name for this ordinal index, if any
        let name = name_map.iter()
            .find(|(_, idx)| *idx as usize == i)
            .map(|(n, _)| n.clone())
            .filter(|n| !n.is_empty());

        // Forwarded export: addr_rva falls inside the export directory
        let (is_extern, forward_information) =
            if addr_rva >= forward_start && addr_rva < forward_end {
                let fwd_str = rva_to_file_offset(addr_rva, sections)
                    .map(|o| {
                        let bytes = read_cstr(data, o);
                        String::from_utf8_lossy(bytes).into_owned()
                    })
                    .unwrap_or_default();
                let fwd_info = split_forward(&fwd_str);
                (Some(true), Some(fwd_info))
            } else {
                (Some(false), None)
            };

        entries.push(ExportEntryInfo {
            name,
            is_extern,
            forward_information,
        });
    }

    ExportInfo {
        export_flags,
        timestamp,
        major_version,
        minor_version,
        ordinal_base:          Some(ordinal_base),
        name:                  dll_name,
        export_addr_table_cnt: Some(eat_cnt as u32),
        names_addr_table_cnt:  Some(name_cnt as u32),
        entries,
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Split a forward string like `"NTDLL.RtlAllocateHeap"` into
/// `ForwardInformation { library: "NTDLL" }`.
fn split_forward(s: &str) -> ForwardInformation {
    match s.find('.') {
        Some(pos) => ForwardInformation {
            library: Some(s[..pos].to_owned()),
        },
        None => ForwardInformation {
            library: None,
        },
    }
}
