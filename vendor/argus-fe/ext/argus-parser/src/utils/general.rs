//! Encoding utilities

/// ULEB128 encoding constants
const ULEB128_VALUE_MASK: u8 = 0x7F;
const ULEB128_CONTINUE_BIT: u8 = 0x80;
const ULEB128_BITS_PER_BYTE: u32 = 7;
const MAX_ULEB128_BYTES: usize = 10;
const MAX_SHIFT_BITS: u32 = 64;

/// Read ULEB128 (unsigned little-endian base 128) value.
///
/// Returns `(value, bytes_read)` or `None` on malformed/truncated input.
#[inline]
pub fn read_uleb128(data: &[u8], offset: usize) -> Option<(u64, usize)> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    let mut bytes_read = 0;

    loop {
        let pos = offset.checked_add(bytes_read)?;
        if pos >= data.len() {
            return None;
        }

        let byte = data[pos];
        bytes_read += 1;

        let value = (byte & ULEB128_VALUE_MASK) as u64;
        result |= value.checked_shl(shift)?;

        if (byte & ULEB128_CONTINUE_BIT) == 0 {
            break;
        }

        shift += ULEB128_BITS_PER_BYTE;

        if shift >= MAX_SHIFT_BITS || bytes_read > MAX_ULEB128_BYTES {
            return None;
        }
    }

    Some((result, bytes_read))
}

/// Convert bytes to lowercase hexadecimal string
#[inline]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    
    for &byte in bytes {
        result.push(HEX_CHARS[(byte >> 4) as usize] as char);
        result.push(HEX_CHARS[(byte & 0xf) as usize] as char);
    }
    result
}

/// Convert a count of days since Unix epoch to (year, month, day).
/// Algorithm from http://howardhinnant.github.io/date_algorithms.html
pub fn days_to_ymd(mut days: i64) -> (i64, u32, u32) {
    days += 719468;
    let era = if days >= 0 { days } else { days - 146096 } / 146097;
    let doe = (days - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

/// Convert FILETIME (100-ns intervals since 1601-01-01) to ISO 8601 string.
pub fn filetime_to_iso8601(ft: u64) -> Option<String> {
    const FILETIME_UNIX_DIFF: u64 = 11_644_473_600;
    let secs_since_1601 = ft / 10_000_000;
    if secs_since_1601 < FILETIME_UNIX_DIFF {
        return None;
    }
    let unix_secs = secs_since_1601 - FILETIME_UNIX_DIFF;

    let days = unix_secs / 86400;
    let rem = unix_secs % 86400;
    let hours = rem / 3600;
    let minutes = (rem % 3600) / 60;
    let seconds = rem % 60;

    let (year, month, day) = days_to_ymd(days as i64);
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hours, minutes, seconds
    ))
}

/// Format Unix timestamp (seconds) as ISO 8601 string.
pub fn unix_secs_to_iso8601(unix_secs: u64) -> String {
    let days = unix_secs / 86400;
    let rem = unix_secs % 86400;
    let hours = rem / 3600;
    let minutes = (rem % 3600) / 60;
    let seconds = rem % 60;

    let (year, month, day) = days_to_ymd(days as i64);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hours, minutes, seconds
    )
}
