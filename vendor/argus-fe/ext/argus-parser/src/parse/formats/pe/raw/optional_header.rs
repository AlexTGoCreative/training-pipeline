//! IMAGE_OPTIONAL_HEADER raw parser (handles both PE32 and PE32+).

use crate::types::pe::optional_header::OptionalHeaderInfo;
use super::primitives::{u8_at, u16_le, u32_le, u64_le};

// ── PE magic ──────────────────────────────────────────────────────────────────

pub const PE32_MAGIC:  u16 = 0x010b;
pub const PE32P_MAGIC: u16 = 0x020b;

// ── DLL characteristics flags ─────────────────────────────────────────────────

mod dll_chars {
    pub const HIGH_ENTROPY_VA:       u32 = 0x0020;
    pub const DYNAMIC_BASE:          u32 = 0x0040;
    pub const FORCE_INTEGRITY:       u32 = 0x0080;
    pub const NX_COMPAT:             u32 = 0x0100;
    pub const NO_ISOLATION:          u32 = 0x0200;
    pub const NO_SEH:                u32 = 0x0400;
    pub const NO_BIND:               u32 = 0x0800;
    pub const APPCONTAINER:          u32 = 0x1000;
    pub const WDM_DRIVER:            u32 = 0x2000;
    pub const GUARD_CF:              u32 = 0x4000;
    pub const TERMINAL_SERVER_AWARE: u32 = 0x8000;
}

const DLL_CHAR_TABLE: &[(u32, &str)] = &[
    (dll_chars::HIGH_ENTROPY_VA,       "HIGH_ENTROPY_VA"),
    (dll_chars::DYNAMIC_BASE,          "DYNAMIC_BASE"),
    (dll_chars::FORCE_INTEGRITY,       "FORCE_INTEGRITY"),
    (dll_chars::NX_COMPAT,             "NX_COMPAT"),
    (dll_chars::NO_ISOLATION,          "NO_ISOLATION"),
    (dll_chars::NO_SEH,                "NO_SEH"),
    (dll_chars::NO_BIND,               "NO_BIND"),
    (dll_chars::APPCONTAINER,          "APPCONTAINER"),
    (dll_chars::WDM_DRIVER,            "WDM_DRIVER"),
    (dll_chars::GUARD_CF,              "GUARD_CF"),
    (dll_chars::TERMINAL_SERVER_AWARE, "TERMINAL_SERVER_AWARE"),
];

fn dll_char_list(raw: u32) -> Vec<&'static str> {
    DLL_CHAR_TABLE.iter()
        .filter(|(f, _)| raw & f != 0)
        .map(|(_, n)| *n)
        .collect()
}

pub fn subsystem_name(val: u16) -> &'static str {
    match val {
        1  => "NATIVE",
        2  => "WINDOWS_GUI",
        3  => "WINDOWS_CUI",
        5  => "OS2_CUI",
        7  => "POSIX_CUI",
        8  => "NATIVE_WINDOWS",
        9  => "WINDOWS_CE_GUI",
        10 => "EFI_APPLICATION",
        11 => "EFI_BOOT_SERVICE_DRIVER",
        12 => "EFI_RUNTIME_DRIVER",
        13 => "EFI_ROM",
        14 => "XBOX",
        16 => "WINDOWS_BOOT_APPLICATION",
        _  => "UNKNOWN",
    }
}

// ── Parser ────────────────────────────────────────────────────────────────────

/// Parse IMAGE_OPTIONAL_HEADER (PE32 or PE32+) at `oh_off`.
///
/// Returns `None` if `opt_hdr_size == 0` (header absent) or if the magic
/// word is neither `0x010b` (PE32) nor `0x020b` (PE32+).
pub fn parse_optional_header(
    data: &[u8],
    oh_off: usize,
    opt_hdr_size: u16,
) -> Option<OptionalHeaderInfo> {
    if opt_hdr_size == 0 {
        return None;
    }

    let magic = u16_le(data, oh_off)?;
    if magic != PE32_MAGIC && magic != PE32P_MAGIC {
        return None;
    }

    let is64 = magic == PE32P_MAGIC;
    let mut o = OptionalHeaderInfo::default();

    // Fields at the same offsets for both variants
    o.major_linker_version      = u8_at(data, oh_off + 0x02);
    o.minor_linker_version      = u8_at(data, oh_off + 0x03);
    o.sizeof_code               = u32_le(data, oh_off + 0x04);
    o.sizeof_initialized_data   = u32_le(data, oh_off + 0x08);
    o.sizeof_uninitialized_data = u32_le(data, oh_off + 0x0c);
    o.addressof_entrypoint      = u32_le(data, oh_off + 0x10);
    o.baseof_code               = u32_le(data, oh_off + 0x14);

    if is64 {
        // PE32+: no BaseOfData; ImageBase is a u64 at +0x18
        o.imagebase   = u64_le(data, oh_off + 0x18);
        let s = oh_off + 0x20;
        o.section_alignment              = u32_le(data, s);
        o.file_alignment                 = u32_le(data, s + 0x04);
        o.major_operating_system_version = u16_le(data, s + 0x08);
        o.minor_operating_system_version = u16_le(data, s + 0x0a);
        o.major_image_version            = u16_le(data, s + 0x0c);
        o.minor_image_version            = u16_le(data, s + 0x0e);
        o.major_subsystem_version        = u16_le(data, s + 0x10);
        o.minor_subsystem_version        = u16_le(data, s + 0x12);
        o.win32_version_value            = u32_le(data, s + 0x14);
        o.sizeof_image                   = u32_le(data, s + 0x18);
        o.sizeof_headers                 = u32_le(data, s + 0x1c);
        o.checksum                       = u32_le(data, s + 0x20);
        let subsys                       = u16_le(data, s + 0x24).unwrap_or(0);
        o.subsystem                      = subsystem_name(subsys);
        let dll_c                        = u16_le(data, s + 0x26).unwrap_or(0) as u32;
        o.dll_characteristics_list       = dll_char_list(dll_c);
        o.sizeof_stack_reserve           = u64_le(data, s + 0x28);
        o.sizeof_stack_commit            = u64_le(data, s + 0x30);
        o.sizeof_heap_reserve            = u64_le(data, s + 0x38);
        o.sizeof_heap_commit             = u64_le(data, s + 0x40);
        o.loader_flags                   = u32_le(data, s + 0x48);
        o.numberof_rva_and_size          = u32_le(data, s + 0x4c);
    } else {
        // PE32: BaseOfData at +0x18 (unused), ImageBase (u32) at +0x1c
        o.imagebase   = u32_le(data, oh_off + 0x1c).map(|v| v as u64);
        let s = oh_off + 0x20;
        o.section_alignment              = u32_le(data, s);
        o.file_alignment                 = u32_le(data, s + 0x04);
        o.major_operating_system_version = u16_le(data, s + 0x08);
        o.minor_operating_system_version = u16_le(data, s + 0x0a);
        o.major_image_version            = u16_le(data, s + 0x0c);
        o.minor_image_version            = u16_le(data, s + 0x0e);
        o.major_subsystem_version        = u16_le(data, s + 0x10);
        o.minor_subsystem_version        = u16_le(data, s + 0x12);
        o.win32_version_value            = u32_le(data, s + 0x14);
        o.sizeof_image                   = u32_le(data, s + 0x18);
        o.sizeof_headers                 = u32_le(data, s + 0x1c);
        o.checksum                       = u32_le(data, s + 0x20);
        let subsys                       = u16_le(data, s + 0x24).unwrap_or(0);
        o.subsystem                      = subsystem_name(subsys);
        let dll_c                        = u16_le(data, s + 0x26).unwrap_or(0) as u32;
        o.dll_characteristics_list       = dll_char_list(dll_c);
        // stack/heap are u32 in PE32 — widen to u64
        o.sizeof_stack_reserve           = u32_le(data, s + 0x28).map(|v| v as u64);
        o.sizeof_stack_commit            = u32_le(data, s + 0x2c).map(|v| v as u64);
        o.sizeof_heap_reserve            = u32_le(data, s + 0x30).map(|v| v as u64);
        o.sizeof_heap_commit             = u32_le(data, s + 0x34).map(|v| v as u64);
        o.loader_flags                   = u32_le(data, s + 0x38);
        o.numberof_rva_and_size          = u32_le(data, s + 0x3c);
    }

    Some(o)
}
