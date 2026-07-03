//! Raw byte-read primitives.
//!
//! All helpers operate on an immutable byte slice and return `Option<T>`,
//! yielding `None` when the requested range extends past the slice end.
//! No allocations, no panics.

#[inline(always)]
pub fn u8_at(data: &[u8], off: usize) -> Option<u8> {
    data.get(off).copied()
}

#[inline(always)]
pub fn u16_le(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

#[inline(always)]
pub fn u32_le(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline(always)]
pub fn u64_le(data: &[u8], off: usize) -> Option<u64> {
    data.get(off..off + 8)
        .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

/// Like `u32_le` but tolerates a short read at end-of-file: missing bytes are
/// treated as `0x00`.  Used for `e_lfanew` (offset 0x3C) where a tiny file may
/// have only 1–3 bytes available and the actual value still fits there.
pub fn partial_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let available = data.len().saturating_sub(off);
    if available == 0 {
        return None;
    }
    let take = available.min(4);
    let mut buf = [0u8; 4];
    buf[..take].copy_from_slice(&data[off..off + take]);
    Some(u32::from_le_bytes(buf))
}
