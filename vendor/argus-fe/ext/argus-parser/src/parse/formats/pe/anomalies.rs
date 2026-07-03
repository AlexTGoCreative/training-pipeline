//! Raw-bytes PE anomaly pre-scan
//!
//! Runs directly on mmap'd bytes **before** (and regardless of) LIEF parsing.
//! Zero allocation, zero FFI — just byte reads on the already-mapped data.
//!
//! The anomaly flags are useful in two ways:
//!   1. When LIEF fails, they give partial signal instead of a blank result.
//!   2. When LIEF succeeds, they capture spec violations LIEF silently accepted,
//!      which are themselves features for downstream ML / detection logic.
//!
//! Structural fields known to be abused for evasion (from corkami + in-the-wild):
//!   - `e_lfanew` overlap / huge value
//!   - `SizeOfOptionalHeader == 0`
//!   - `NumberOfSections == 0` (code lives in header padding)
//!   - Sections with `PointerToRawData == 0` (raw data at file offset 0)
//!   - File smaller than minimum valid PE (97 bytes)

use serde::Serialize;

/// Minimum byte count for a structurally plausible PE.
/// DOS stub (64) + NT sig (4) + FILE_HEADER (20) + minimal OPT (0) + 1 section (0) = 88 bytes,
/// but in practice nothing under 97 bytes has been loadable since DOS days.
const MIN_PE_BYTES: usize = 97;

/// Offset of e_lfanew inside IMAGE_DOS_HEADER
const E_LFANEW_OFFSET: usize = 0x3c;

/// Minimum value for e_lfanew to not overlap IMAGE_DOS_HEADER (= sizeof(IMAGE_DOS_HEADER))
const DOS_HEADER_SIZE: u32 = 64;

/// Everything the pre-scan can learn about a file from raw bytes alone.
/// All fields are always populated; they carry meaning for all outcomes
/// (LIEF success, LIEF failure, non-PE file).
#[derive(Debug, Serialize, Default, Clone)]
pub struct PeAnomalies {
    // ── Basic magic ──────────────────────────────────────────────────

    /// File starts with MZ (0x4D 0x5A)
    pub has_mz_magic: bool,

    /// Bytes at e_lfanew are "PE\0\0"
    pub has_pe_signature: bool,

    // ── File size ────────────────────────────────────────────────────

    /// File smaller than the minimum ever seen for a loadable PE (97B)
    pub file_too_small: bool,

    /// File size in bytes (redundant with common_data but useful here for ratio checks)
    pub file_size_bytes: u64,

    // ── e_lfanew anomalies ───────────────────────────────────────────

    /// Raw value of IMAGE_DOS_HEADER.e_lfanew
    pub e_lfanew: Option<u32>,

    /// e_lfanew < 64 — NT headers overlap the DOS header structure itself.
    /// Used by: tiny.exe, tinyW7.exe, sc.exe, nothing.dll, d_tiny.dll
    pub e_lfanew_overlaps_dos_header: bool,

    /// e_lfanew >= file_size — NT headers point past the end of the file
    pub e_lfanew_beyond_file: bool,

    /// e_lfanew > file_size / 2 — NT headers in the second half of the file.
    /// Normal files have headers near the start.  
    /// Used by: no0code.exe (e_lfanew at byte 16M of a 16M file)
    pub e_lfanew_in_last_half: bool,

    // ── NT header anomalies ──────────────────────────────────────────

    /// IMAGE_FILE_HEADER.NumberOfSections
    pub number_of_sections: Option<u16>,

    /// NumberOfSections == 0 — code must live in the header/stub area.
    /// Used by: tiny.exe, nosectionW7.exe, mini.exe, sc.exe, nothing.dll, no0code.exe
    pub no_sections: bool,

    /// IMAGE_FILE_HEADER.SizeOfOptionalHeader
    pub size_of_optional_header: Option<u16>,

    /// SizeOfOptionalHeader == 0 — optional header declared absent.
    /// Spec requires >= 224 (PE32) or 240 (PE32+).
    /// Used by: nullSOH-XP.exe, tiny.exe, nosectionW7.exe, mini.exe
    pub size_of_optional_header_zero: bool,

    // ── Section table anomalies ──────────────────────────────────────

    /// At least one section has PointerToRawData == 0 with SizeOfRawData > 0.
    /// Raw data starts at file offset 0, overlapping the DOS / PE headers.
    /// Used by: ddsect.exe, hdrcode.exe
    pub section_raw_data_at_offset_zero: bool,

    /// At least one section's raw data extends beyond the end of the file
    pub section_raw_data_beyond_file: bool,

    /// Section table itself extends beyond the end of the file
    pub section_table_beyond_file: bool,
}

// ── Read helpers ─────────────────────────────────────────────────────────────

/// Read a little-endian u16 from `data` at `offset`, or None if out-of-bounds.
#[inline(always)]
fn read_u16_le(data: &[u8], offset: usize) -> Option<u16> {
    data.get(offset..offset + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

/// Read a little-endian u32 from `data` at `offset`, or None if out-of-bounds.
#[inline(always)]
fn read_u32_le(data: &[u8], offset: usize) -> Option<u32> {
    data.get(offset..offset + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Like `read_u32_le` but tolerates a short read at EOF: missing bytes are
/// zero-padded.  Used for e_lfanew so a file that ends at offset 61 or 62
/// can still produce a value from the 1–3 available bytes.
fn partial_u32_le(data: &[u8], offset: usize) -> Option<u32> {
    let available = data.len().saturating_sub(offset);
    if available == 0 {
        return None;
    }
    let take = available.min(4);
    let mut buf = [0u8; 4];
    buf[..take].copy_from_slice(&data[offset..offset + take]);
    Some(u32::from_le_bytes(buf))
}

// ── Public API ────────────────────────────────────────────────────────────────

/// Scan raw mmap bytes and return `PeAnomalies`.
///
/// Called unconditionally in `pe_collector.rs` on the mmap slice,
/// before LIEF is invoked and regardless of the LIEF outcome.
/// Cost: a handful of byte reads — effectively free.
pub fn scan_pe_anomalies(data: &[u8]) -> PeAnomalies {
    let file_size = data.len();
    let mut a = PeAnomalies {
        file_size_bytes: file_size as u64,
        file_too_small: file_size < MIN_PE_BYTES,
        ..Default::default()
    };

    // ── MZ magic ─────────────────────────────────────────────────────
    a.has_mz_magic = data.get(0..2) == Some(b"MZ");

    if !a.has_mz_magic {
        return a;
    }

    // ── e_lfanew ─────────────────────────────────────────────────────
    // Use partial read so files that are 61–63 bytes long can still yield
    // the value (missing bytes are zero-padded, identical to raw_parser).
    let e_lfanew = match partial_u32_le(data, E_LFANEW_OFFSET) {
        Some(v) => v,
        None => return a,
    };
    a.e_lfanew = Some(e_lfanew);
    a.e_lfanew_overlaps_dos_header = e_lfanew < DOS_HEADER_SIZE;
    a.e_lfanew_beyond_file = e_lfanew as usize >= file_size;
    a.e_lfanew_in_last_half = (e_lfanew as usize) > file_size / 2;

    // ── PE signature ("PE\0\0") ───────────────────────────────────────
    let nt_offset = e_lfanew as usize;
    if nt_offset + 4 > file_size {
        return a;
    }
    a.has_pe_signature = data.get(nt_offset..nt_offset + 4) == Some(b"PE\0\0");

    if !a.has_pe_signature {
        return a;
    }

    // ── IMAGE_FILE_HEADER ─────────────────────────────────────────────
    // Signature (4) | Machine (2) | NumberOfSections (2) | TimeDateStamp (4)
    // | PtrToSymbolTable (4) | NumberOfSymbols (4) | SizeOfOptionalHeader (2)
    // | Characteristics (2)  — total 20 bytes
    let fh_offset = nt_offset + 4; // past the PE\0\0 signature

    let num_sections = read_u16_le(data, fh_offset + 2);
    a.number_of_sections = num_sections;
    a.no_sections = num_sections == Some(0);

    let opt_hdr_size = read_u16_le(data, fh_offset + 16);
    a.size_of_optional_header = opt_hdr_size;
    a.size_of_optional_header_zero = opt_hdr_size == Some(0);

    // ── Section table ─────────────────────────────────────────────────
    // Section table starts immediately after the optional header
    let num_sections = num_sections.unwrap_or(0) as usize;
    let opt_size = opt_hdr_size.unwrap_or(0) as usize;

    // fh_offset + 20 (sizeof FILE_HEADER) + opt_hdr_size
    let section_table_start = fh_offset + 20 + opt_size;
    // Each IMAGE_SECTION_HEADER is 40 bytes
    let section_table_end = section_table_start + num_sections * 40;

    a.section_table_beyond_file = section_table_end > file_size;

    // Walk section headers
    for i in 0..num_sections {
        let sh_offset = section_table_start + i * 40;
        if sh_offset + 40 > file_size {
            break; // already flagged by section_table_beyond_file
        }

        // SizeOfRawData at +16, PointerToRawData at +20
        let size_of_raw = read_u32_le(data, sh_offset + 16).unwrap_or(0);
        let ptr_to_raw  = read_u32_le(data, sh_offset + 20).unwrap_or(0);

        if ptr_to_raw == 0 && size_of_raw > 0 {
            a.section_raw_data_at_offset_zero = true;
        }

        let raw_end = ptr_to_raw as usize + size_of_raw as usize;
        if size_of_raw > 0 && raw_end > file_size {
            a.section_raw_data_beyond_file = true;
        }
    }

    a
}
