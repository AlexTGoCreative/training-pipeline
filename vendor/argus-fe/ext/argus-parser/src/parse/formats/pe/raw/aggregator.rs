//! Lenient raw-bytes PE parser — aggregator (public entry point).
//!
//! Called only when the primary parser (LIEF) fails.  Stitches together the
//! sub-module parsers into a single `LenientPeData` result, using the same
//! output types as the LIEF modules so `pe_collector.rs` sees a uniform
//! `PEData` regardless of which path ran.
//!
//! Tolerates spec violations that mainstream parsers reject but Windows loads:
//!   • e_lfanew < 64  (NT headers overlap the DOS header)
//!   • SizeOfOptionalHeader == 0  (optional header absent)
//!   • NumberOfSections == 0  (code lives in header padding)
//!   • File smaller than 64 bytes  (reads whatever bytes exist)
//!   • Reversed `ZM` magic  (accepted by Windows XP loader)

use crate::types::pe::dos_header::DosHeaderInfo;
use crate::types::pe::header::HeaderInfo;
use crate::types::pe::optional_header::OptionalHeaderInfo;
use crate::types::pe::sections::SectionInfo;
use crate::types::pe::imports::ImportInfo;
use crate::types::pe::exports::ExportInfo;
use crate::types::pe::delay_imports::DelayImportInfo;
use crate::parse::errors::ErrorCollector;

use super::primitives::partial_u32_le;
use super::dos_header::parse_dos_header;
use super::file_header::{parse_file_header, file_chars};
use super::optional_header::{parse_optional_header, PE32P_MAGIC};
use super::sections::parse_sections;
use super::imports::parse_imports;
use super::exports::parse_exports;
use super::delay_imports::parse_delay_imports;

// ── Result type ───────────────────────────────────────────────────────────────

/// Everything extractable from a malformed-but-parseable PE.
/// Field types match the LIEF extractor outputs so `pe_collector.rs` can
/// populate `PEData` identically from either path.
pub struct LenientPeData {
    pub dos_header:      DosHeaderInfo,
    pub header:          HeaderInfo,
    pub optional_header: OptionalHeaderInfo,
    pub sections:        Vec<SectionInfo>,
    pub imports:         Vec<ImportInfo>,
    pub exports:         ExportInfo,
    pub delay_imports:   Vec<DelayImportInfo>,
    /// `"x86"` | `"x64"` | `"ARM"` | `"ARM64"` | `"IA64"` | `"Unknown"`
    pub architecture:    &'static str,
    pub is_dll:          bool,
    pub entry_point:     u32,
    /// `"EXE"` | `"DLL"` | `"SYS"`
    pub file_subtype:    &'static str,
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Minimal result returned when we have MZ magic but cannot reach NT headers.
fn minimal(dos_header: DosHeaderInfo) -> LenientPeData {
    LenientPeData {
        dos_header,
        header:          HeaderInfo::default(),
        optional_header: OptionalHeaderInfo::default(),
        sections:        Vec::new(),
        imports:         Vec::new(),
        exports:         ExportInfo::default(),
        delay_imports:   Vec::new(),
        architecture:    "Unknown",
        is_dll:          false,
        entry_point:     0,
        file_subtype:    "EXE",
    }
}

// ── Public API ────────────────────────────────────────────────────────────────

/// Parse a PE file from raw mmap bytes using a lenient strategy.
///
/// Returns `Some(LenientPeData)` when the file has at least an MZ magic and a
/// plausible NT header pointer, even if many spec rules are violated.
/// Returns `None` only when no MZ magic is present — i.e. truly not a PE.
///
/// Detected anomalies are recorded as warnings on `error_collector` so they
/// appear in the output while keeping `parse_success = true`.
pub fn parse_lenient(
    data: &[u8],
    error_collector: &mut ErrorCollector,
) -> Option<LenientPeData> {
    let file_size = data.len();

    // Accept MZ (standard) and ZM (reversed — corkami dosZMXP, Windows XP loader)
    let magic_ok = matches!(data.get(0..2), Some(b"MZ") | Some(b"ZM"));
    if !magic_ok {
        return None;
    }
    if data.get(0..2) == Some(b"ZM") {
        error_collector.add_warning(
            "Lenient parse: reversed ZM magic (DOS stub accepted by Windows XP loader)".into(),
            None,
        );
    }

    // ── DOS header ───────────────────────────────────────────────────────────
    let dos_header = parse_dos_header(data);

    // e_lfanew at 0x3C — partial read tolerated for files < 64 bytes
    let e_lfanew = match partial_u32_le(data, 0x3c) {
        Some(v) => v as usize,
        None => {
            error_collector.add_warning(
                "Lenient parse: file has no byte at offset 0x3C (e_lfanew)".into(),
                None,
            );
            return Some(minimal(dos_header));
        }
    };

    if e_lfanew < 64 {
        error_collector.add_warning(
            format!(
                "Lenient parse: e_lfanew={} overlaps IMAGE_DOS_HEADER (< 64)",
                e_lfanew
            ),
            None,
        );
    }
    if e_lfanew >= file_size {
        error_collector.add_warning(
            format!(
                "Lenient parse: e_lfanew={} is beyond file end ({}B)",
                e_lfanew, file_size
            ),
            None,
        );
        return Some(minimal(dos_header));
    }

    // ── PE signature "PE\0\0" ────────────────────────────────────────────────
    if data.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0") {
        error_collector.add_warning(
            format!("Lenient parse: PE signature not found at e_lfanew={}", e_lfanew),
            None,
        );
        return Some(minimal(dos_header));
    }

    // ── IMAGE_FILE_HEADER  ───────────────────────────────────────────────────
    let fh_off = e_lfanew + 4;
    let header = parse_file_header(data, fh_off);

    let chars_raw    = header.characteristics.unwrap_or(0);
    let num_sections = header.number_of_sections.unwrap_or(0) as usize;
    let opt_hdr_size = header.size_of_optional_header.unwrap_or(0);
    let machine_raw  = header.machine.unwrap_or(0);

    if opt_hdr_size == 0 {
        error_collector.add_warning(
            "Lenient parse: SizeOfOptionalHeader=0, optional header absent".into(),
            None,
        );
    }
    if num_sections == 0 {
        error_collector.add_warning(
            "Lenient parse: NumberOfSections=0, code likely in header padding".into(),
            None,
        );
    }

    // ── IMAGE_OPTIONAL_HEADER ────────────────────────────────────────────────
    let oh_off = fh_off + 20; // sizeof IMAGE_FILE_HEADER == 20
    let optional_header = parse_optional_header(data, oh_off, opt_hdr_size)
        .unwrap_or_default();

    let entry_point = optional_header.addressof_entrypoint.unwrap_or(0);

    // ── Metadata derived from headers ────────────────────────────────────────
    let architecture = match machine_raw as u16 {
        0x014c                    => "x86",
        0x8664                    => "x64",
        0x01c0 | 0x01c2 | 0x01c4 => "ARM",
        0xaa64                    => "ARM64",
        0x0200                    => "IA64",
        _                         => "Unknown",
    };

    let is_dll = chars_raw & file_chars::DLL != 0;
    let file_subtype = if is_dll {
        "DLL"
    } else if chars_raw & file_chars::SYSTEM != 0 {
        "SYS"
    } else {
        "EXE"
    };

    // ── Section table ────────────────────────────────────────────────────────
    let sect_off = oh_off + opt_hdr_size as usize;
    let sections = parse_sections(data, sect_off, num_sections);

    // ── Imports / Exports / Delay-imports ────────────────────────────────────
    // Read magic directly from raw bytes — OptionalHeaderInfo has no magic field.
    use super::primitives::u16_le as r16;
    let oh_magic = r16(data, oh_off).unwrap_or(0);
    let is64     = oh_magic == PE32P_MAGIC;

    // DataDirectory entries live at oh_off + 96 (PE32) or oh_off + 112 (PE32+)
    // Each entry is 8 bytes: RVA (u32) + Size (u32)
    let dd_base = if is64 { oh_off + 0x70 } else { oh_off + 0x60 };

    let dd_rva  = |idx: usize| -> (u32, u32) {
        use super::primitives::u32_le as r32;
        let off = dd_base + idx * 8;
        (r32(data, off).unwrap_or(0), r32(data, off + 4).unwrap_or(0))
    };

    let (export_rva,       export_size) = dd_rva(0);
    let (import_rva,       _)           = dd_rva(1);
    let (delay_import_rva, _)           = dd_rva(13);

    let imports       = if import_rva != 0 {
        parse_imports(data, import_rva, &sections, is64)
    } else {
        Vec::new()
    };

    let exports       = if export_rva != 0 {
        parse_exports(data, export_rva, export_size, &sections)
    } else {
        ExportInfo::default()
    };

    let delay_imports = if delay_import_rva != 0 {
        parse_delay_imports(data, delay_import_rva, &sections, is64)
    } else {
        Vec::new()
    };

    Some(LenientPeData {
        dos_header,
        header,
        optional_header,
        sections,
        imports,
        exports,
        delay_imports,
        architecture,
        is_dll,
        entry_point,
        file_subtype,
    })
}
