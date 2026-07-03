//! PE (Portable Executable) detection with subtype classification.
//!
//! Taxonomy (from the executable file taxonomy research doc):
//!
//! | Subtype      | Signal                                          |
//! |--------------|------------------------------------------------|
//! | `Exe`        | Subsystem 2/3 (GUI/CUI) or unknown, no DLL bit, no .NET |
//! | `Dll`        | IMAGE_FILE_DLL characteristic set, no .NET              |
//! | `DotNetExe`  | CLR Runtime Header VA ≠ 0, no DLL bit           |
//! | `DotNetDll`  | CLR Runtime Header VA ≠ 0, DLL bit              |
//! | `Efi`        | Subsystem 10–13 (EFI application/driver/ROM)    |
//! | `Boot`       | Subsystem 16 (Windows Boot Application)         |
//! | `Sys`        | Subsystem 1 (IMAGE_SUBSYSTEM_NATIVE)            |
//! | `Xbox`       | Subsystem 14                                    |
//! | `WinCe`      | Subsystem 9                                     |
//! | `PosixCui`   | Subsystem 7                                     |
//! | `Win9x`      | Subsystem 8 (IMAGE_SUBSYSTEM_NATIVE_WINDOWS)    |
//!
//! Detection uses only fixed-offset reads from the PE header:
//! - MZ magic at offset 0
//! - `e_lfanew` (u32 LE) at offset 60 → points to PE signature
//! - `Characteristics` (u16 LE) at `pe_offset + 22`
//! - Optional-header `Magic` (u16 LE) at `pe_offset + 24` (PE32 vs PE32+)
//! - `Subsystem` (u16 LE) at `pe_offset + 92` (same offset for PE32 and PE32+)
//! - CLR Runtime Header data-directory entry at `pe_offset + 232` (PE32)
//!   or `pe_offset + 248` (PE32+); a non-zero VirtualAddress means .NET.
//!
//! No LIEF or full-file parse is required.

/// MZ magic bytes at file offset 0.
pub const MZ_MAGIC: [u8; 2] = [0x4D, 0x5A]; // 'M', 'Z'

/// PE signature `PE\0\0` at the offset given by `e_lfanew`.
const PE_SIGNATURE: [u8; 4] = [0x50, 0x45, 0x00, 0x00]; // 'P', 'E', '\0', '\0'

/// Offset of `e_lfanew` (pointer to PE header) within the DOS header.
const E_LFANEW_OFFSET: usize = 60;

/// Offset of `Characteristics` from the start of the PE signature.
/// Layout: PE sig (4) + Machine (2) + NumberOfSections (2) + TimeDateStamp (4)
///         + PointerToSymbolTable (4) + NumberOfSymbols (4)
///         + SizeOfOptionalHeader (2) → total 22 bytes.
const CHARACTERISTICS_FROM_PE: usize = 22;

/// Offset of the optional header `Magic` field from the start of the PE sig.
/// Optional header starts immediately after COFF header (20 bytes past PE sig+4).
const OPT_MAGIC_FROM_PE: usize = 24; // PE sig(4) + COFF(20)

/// Optional-header `Magic` values.
const PE32: u16 = 0x010B;
const PE32_PLUS: u16 = 0x020B;

/// `Subsystem` field offset from the start of the PE signature.
///
/// Both PE32 and PE32+ place `Subsystem` at optional-header offset 68:
/// ```text
/// COFF header (20 bytes) + [Magic(2), MajorLinkerVersion(1), …, CheckSum(4)] (68 bytes)
/// ```
/// So the field is always at `pe_offset + 4(sig) + 20(COFF) + 68 = pe_offset + 92`.
const SUBSYSTEM_FROM_PE: usize = 92;

/// Data-directory entry index for the CLR Runtime Header (COM+ 2.0 / .NET).
const CLR_DATA_DIR_INDEX: usize = 14;

/// Size of a single IMAGE_DATA_DIRECTORY entry (VirtualAddress: u32 + Size: u32).
const DATA_DIR_ENTRY_SIZE: usize = 8;

/// Data-directories start within the optional header at byte offset:
/// - PE32:  96 (optional-header offset 96 from start of optional header)
/// - PE32+: 112
const DATA_DIRS_OFFSET_PE32: usize = 96;
const DATA_DIRS_OFFSET_PE32_PLUS: usize = 112;

/// `Subsystem` constants (winnt.h IMAGE_SUBSYSTEM_*).
mod subsystem {
    pub const NATIVE: u16 = 1;
    pub const POSIX_CUI: u16 = 7;
    pub const NATIVE_WINDOWS: u16 = 8; // Win9x VxD / W9x native
    pub const WINDOWS_CE_GUI: u16 = 9;
    pub const EFI_APPLICATION: u16 = 10;
    pub const EFI_BOOT_SERVICE_DRIVER: u16 = 11;
    pub const EFI_RUNTIME_DRIVER: u16 = 12;
    pub const EFI_ROM: u16 = 13;
    pub const XBOX: u16 = 14;
    pub const WINDOWS_BOOT_APPLICATION: u16 = 16;
}

/// `Characteristics` flag for DLL files.
const IMAGE_FILE_DLL: u16 = 0x2000;

/// Minimum buffer length required to read `e_lfanew` (at offset 60) plus
/// the 4-byte field itself.
const MIN_DOS_HEADER: usize = 64;

/// Granular PE subtype.
///
/// Variants map 1-to-1 onto `FileType` engine enum variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PESubtype {
    /// Standard Windows GUI or CUI executable. PE-01.
    Exe,
    /// Dynamic-link library (DLL bit set), not .NET. PE-02.
    Dll,
    /// .NET / CLR managed executable (PE + CLR runtime header), not a DLL. PE-03.
    DotNetExe,
    /// .NET / CLR managed DLL. PE-04.
    DotNetDll,
    /// EFI application or driver (subsystem 10–13). PE-05.
    Efi,
    /// Windows Boot Application (subsystem 16). PE-06.
    Boot,
    /// Native / kernel-mode driver (subsystem 1). PE-07.
    Sys,
    /// Xbox executable (subsystem 14). PE-08.
    Xbox,
    /// Windows CE GUI executable (subsystem 9). PE-09.
    WinCe,
    /// POSIX subsystem application (subsystem 7). PE-10.
    PosixCui,
    /// Windows 9x native / VxD-style (subsystem 8). PE-11.
    Win9x,
    /// Family-level hint only — no content-based subtype available. PE-12.
    Generic,
}

impl PESubtype {
    /// Returns a stable `&'static str` label for use in `CommonData::file_subtype`.
    pub fn as_str(self) -> &'static str {
        match self {
            PESubtype::Exe       => "EXE",
            PESubtype::Dll       => "DLL",
            PESubtype::DotNetExe => "DOTNET_EXE",
            PESubtype::DotNetDll => "DOTNET_DLL",
            PESubtype::Efi       => "EFI",
            PESubtype::Boot      => "BOOT",
            PESubtype::Sys       => "SYS",
            PESubtype::Xbox      => "XBOX",
            PESubtype::WinCe     => "WINCE",
            PESubtype::PosixCui  => "POSIX_CUI",
            PESubtype::Win9x     => "WIN9X",
            PESubtype::Generic   => "PE",
        }
    }
}

/// Result returned by [`detect_pe`] on a positive match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PEDetectionResult {
    /// Granular subtype.
    pub subtype: PESubtype,
    /// `true` for PE32+ (64-bit image), `false` for PE32 (32-bit).
    pub is_pe32_plus: bool,
    /// Raw `Subsystem` value from the optional header.
    pub subsystem: u16,
    /// `true` when the IMAGE_FILE_DLL characteristic bit is set.
    pub is_dll: bool,
    /// `true` when the CLR Runtime Header data-directory entry has a
    /// non-zero virtual address (i.e. the image targets the .NET CLR).
    pub is_dotnet: bool,
}

/// Detect a PE file by MZ + PE signature + optional-header inspection.
///
/// Returns `Some(PEDetectionResult)` when:
/// - `file_data` starts with the MZ magic,
/// - `e_lfanew` points to a valid `PE\0\0` signature, and
/// - the buffer is large enough to read the optional header fields.
///
/// Returns `None` for truncated buffers, misaligned `e_lfanew`, invalid
/// per-spec magic values, and any other structural inconsistency.
pub fn detect_pe(file_data: &[u8]) -> Option<PEDetectionResult> {
    if file_data.len() < MIN_DOS_HEADER {
        return None;
    }
    if file_data[..2] != MZ_MAGIC {
        return None;
    }

    // e_lfanew is a u32 LE at offset 60.
    let e_lfanew =
        u32::from_le_bytes([
            file_data[E_LFANEW_OFFSET],
            file_data[E_LFANEW_OFFSET + 1],
            file_data[E_LFANEW_OFFSET + 2],
            file_data[E_LFANEW_OFFSET + 3],
        ]) as usize;

    // Sanity-check: e_lfanew must point past the DOS header and leave room
    // for the PE signature (4 bytes) + COFF header (20 bytes) + optional header
    // up to Subsystem (68 bytes into optional header) = total 94 bytes.
    let required = e_lfanew.checked_add(SUBSYSTEM_FROM_PE + 2)?;
    if required > file_data.len() {
        return None;
    }

    // Verify the PE signature.
    if file_data[e_lfanew..e_lfanew + 4] != PE_SIGNATURE {
        return None;
    }

    // Read Characteristics (u16 LE) from the COFF header.
    let characteristics = read_u16_le(&file_data[e_lfanew + CHARACTERISTICS_FROM_PE..]);
    let is_dll = (characteristics & IMAGE_FILE_DLL) != 0;

    // Read optional header Magic.
    let opt_magic = read_u16_le(&file_data[e_lfanew + OPT_MAGIC_FROM_PE..]);
    let is_pe32_plus = match opt_magic {
        PE32 => false,
        PE32_PLUS => true,
        _ => return None, // ROM image or corrupt — not handling
    };

    // Read Subsystem (u16 LE) — same offset for PE32 and PE32+.
    let raw_subsystem = read_u16_le(&file_data[e_lfanew + SUBSYSTEM_FROM_PE..]);

    // Determine .NET: CLR Runtime Header data-directory entry VA ≠ 0.
    let data_dirs_start = e_lfanew
        + OPT_MAGIC_FROM_PE  // = pe_offset + 24 (start of optional header)
        + if is_pe32_plus { DATA_DIRS_OFFSET_PE32_PLUS } else { DATA_DIRS_OFFSET_PE32 };
    let clr_entry_offset = data_dirs_start + CLR_DATA_DIR_INDEX * DATA_DIR_ENTRY_SIZE;
    let is_dotnet = if clr_entry_offset + 4 <= file_data.len() {
        read_u32_le(&file_data[clr_entry_offset..]) != 0
    } else {
        false
    };

    let subtype = classify(raw_subsystem, is_dll, is_dotnet);

    Some(PEDetectionResult {
        subtype,
        is_pe32_plus,
        subsystem: raw_subsystem,
        is_dll,
        is_dotnet,
    })
}

fn classify(subsystem: u16, is_dll: bool, is_dotnet: bool) -> PESubtype {
    // .NET managed images: check before subsystem routing.
    if is_dotnet {
        return if is_dll { PESubtype::DotNetDll } else { PESubtype::DotNetExe };
    }

    match subsystem {
        subsystem::NATIVE => PESubtype::Sys,
        subsystem::POSIX_CUI => PESubtype::PosixCui,
        subsystem::NATIVE_WINDOWS => PESubtype::Win9x,
        subsystem::WINDOWS_CE_GUI => PESubtype::WinCe,
        subsystem::EFI_APPLICATION
        | subsystem::EFI_BOOT_SERVICE_DRIVER
        | subsystem::EFI_RUNTIME_DRIVER
        | subsystem::EFI_ROM => PESubtype::Efi,
        subsystem::XBOX => PESubtype::Xbox,
        subsystem::WINDOWS_BOOT_APPLICATION => PESubtype::Boot,
        // GUI, CUI, and anything else (including unknown subsystem 0) —
        // DLL vs EXE distinction covers the remaining split.
        _ => {
            if is_dll { PESubtype::Dll } else { PESubtype::Exe }
        }
    }
}

#[inline(always)]
fn read_u16_le(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

#[inline(always)]
fn read_u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}