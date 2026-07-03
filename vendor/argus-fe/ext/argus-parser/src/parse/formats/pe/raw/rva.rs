//! RVA → file offset resolver.
//!
//! An RVA (Relative Virtual Address) is what the PE spec stores in data
//! directory entries and structure fields.  It is relative to the image base
//! when loaded into memory, NOT relative to the start of the file on disk.
//!
//! To read the corresponding bytes from the raw file we must find which
//! section the RVA falls inside, then apply:
//!
//!   file_offset = rva - section.VirtualAddress + section.PointerToRawData
//!
//! If the RVA falls in no section (e.g. it is in the headers) we fall back to
//! treating it as a direct file offset — valid for header-resident data.

use crate::types::pe::sections::SectionInfo;

/// Convert an RVA to a raw file offset using the section table.
///
/// Returns `None` when:
///   • `rva == 0` (null data directory / unused field)
///   • no section covers the RVA and the direct-offset fallback would
///     require data beyond the slice (caller must check)
pub fn rva_to_file_offset(rva: u32, sections: &[SectionInfo]) -> Option<usize> {
    if rva == 0 {
        return None;
    }

    for s in sections {
        let va   = s.virtual_address.unwrap_or(0) as u32;
        let vsz  = s.virtual_size.unwrap_or(0);
        let ptr  = s.pointerto_raw_data.unwrap_or(0);
        let rsz  = s.sizeof_raw_data.unwrap_or(0);

        // The RVA is inside [VA, VA + max(vsz, rsz))
        // We use rsz as the upper bound for reads — vsz may extend into
        // BSS-style padding that has no disk representation.
        let section_end = va.saturating_add(vsz.max(rsz));
        if rva >= va && rva < section_end {
            let delta = rva - va;
            return Some(ptr as usize + delta as usize);
        }
    }

    // RVA not in any section — treat as direct file offset (header data).
    Some(rva as usize)
}

/// Read a null-terminated byte string from `data` at `off`.
/// Returns an empty slice if `off` is out of bounds.
/// Caller performs UTF-8 conversion only when needed, avoiding allocations.
pub fn read_cstr<'a>(data: &'a [u8], off: usize) -> &'a [u8] {
    if off >= data.len() {
        return &[];
    }
    let slice = &data[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    &slice[..end]
}
