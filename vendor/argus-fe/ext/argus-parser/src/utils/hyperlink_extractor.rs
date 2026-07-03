//! Hyperlink extraction from arbitrary text.
//!
//! Two-layer approach for maximum coverage and correctness:
//!
//! 1. **linkify** — RFC 3986/3987-compliant scanner for any `scheme://` URL.
//!    Handles balanced parentheses, trailing punctuation, Unicode/IRI, and
//!    edge cases that hand-rolled scanners routinely get wrong.
//!
//! 2. **`memchr`-accelerated scan** — catches non-authority schemes that
//!    linkify ignores (`mailto:`, `tel:`) and security-relevant pseudo-schemes
//!    that matter for malware/threat analysis (`data:`, `javascript:`, `mhtml:`,
//!    `vbscript:`).  Uses SIMD-accelerated `memchr` to jump directly to `:`
//!    trigger bytes, then verifies the preceding bytes against known schemes.
//!    Body scanning uses a 256-byte lookup table for O(1) byte classification.
//!
//! Results from both layers are merged, deduplicated by byte range, sorted
//! by offset, and capped at [`MAX_URL_LENGTH`] bytes per URL.
//!
//! Designed to be reused across multiple format parsers (PDF, OOXML, etc.).

use std::sync::LazyLock;
use linkify::{LinkFinder, LinkKind};
use memchr::memchr_iter;
use serde::Serialize;

static LINK_FINDER: LazyLock<LinkFinder> = LazyLock::new(|| {
    let mut finder = LinkFinder::new();
    finder.kinds(&[LinkKind::Url]);
    finder
});

/// Reject any single URL longer than this to bound scan time on adversarial input.
const MAX_URL_LENGTH: usize = 8192;

/// Non-authority schemes that linkify does not detect, keyed by the part
/// *before* the colon.  The manual scanner finds `:` via memchr, then checks
/// if the preceding bytes match one of these (case-insensitive).
/// Ordered longest-first so that a longer prefix wins over a shorter one
/// when both could match.
const EXTRA_SCHEMES: &[&str] = &[
    "javascript",
    "vbscript",
    "mailto",
    "mhtml",
    "data",
    "tel",
];

/// Lookup table: `URL_BYTE_TABLE[b] == true` iff `b` is valid inside a URL
/// body per RFC 3986 (unreserved + sub-delimiters + `:/?#@` + `%*`).
/// Parentheses and brackets are excluded — they are tracked separately for
/// balanced-pair handling.
const fn url_byte_table() -> [bool; 256] {
    let mut t = [false; 256];
    let mut i = 0usize;
    while i < 256 {
        t[i] = match i as u8 {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-' | b'.' | b'_' | b'~'
            | b':' | b'/' | b'?' | b'#' | b'@'
            | b'!' | b'$' | b'&' | b'+' | b',' | b';' | b'='
            | b'*' | b'%' => true,
            _ => false,
        };
        i += 1;
    }
    t
}

const URL_BYTE_TABLE: [bool; 256] = url_byte_table();

/// A hyperlink extracted from text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExtractedHyperlink {
    /// The full URL string.
    pub url: String,

    /// The scheme portion (e.g. `"https"`, `"mailto"`).
    pub scheme: String,

    /// Byte offset of the URL start in the source string.
    pub byte_offset_start: usize,

    /// Byte offset one past the URL end in the source string.
    pub byte_offset_end: usize,
}

/// Extract all hyperlinks from the given text.
///
/// Finds standard URLs via linkify (handles balanced parens, trailing
/// punctuation, Unicode) and supplements with a manual scan for
/// security-relevant non-authority schemes.
///
/// ```
/// use argus_parser::utils::hyperlink_extractor::extract_hyperlinks;
///
/// let links = extract_hyperlinks("visit https://example.com for info");
/// assert_eq!(links.len(), 1);
/// assert_eq!(links[0].url, "https://example.com");
/// assert_eq!(links[0].scheme, "https");
/// ```
pub fn extract_hyperlinks(input: &str) -> Vec<ExtractedHyperlink> {
    let mut results = Vec::with_capacity(4);

    collect_linkify_urls(input, &mut results);
    collect_extra_schemes(input, &mut results);

    results.sort_by_key(|h| h.byte_offset_start);
    results.dedup_by(|b, a| a.byte_offset_start == b.byte_offset_start);
    results
}

// ─── Layer 1: linkify (scheme:// URLs only, no emails) ──────────────────────

fn collect_linkify_urls(input: &str, out: &mut Vec<ExtractedHyperlink>) {
    for link in LINK_FINDER.links(input) {
        let url = link.as_str();
        if url.len() > MAX_URL_LENGTH {
            continue;
        }
        let scheme = extract_scheme(url).unwrap_or("unknown");
        out.push(ExtractedHyperlink {
            url: url.to_string(),
            scheme: scheme.to_string(),
            byte_offset_start: link.start(),
            byte_offset_end: link.end(),
        });
    }
}

/// Build an [`ExtractedHyperlink`] from a raw URL string.
///
/// Extracts the scheme portion and sets byte offsets to zero (suitable for
/// hyperlinks discovered via relationship resolution rather than text scan).
pub fn make_hyperlink(url: &str) -> ExtractedHyperlink {
    let scheme = extract_scheme(url)
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|| "unknown".to_string());

    ExtractedHyperlink {
        url: url.to_string(),
        scheme,
        byte_offset_start: 0,
        byte_offset_end: 0,
    }
}

/// Extract the scheme portion from a URL string (everything before `:`).
fn extract_scheme(url: &str) -> Option<&str> {
    let colon = url.find(':')?;
    let scheme = &url[..colon];
    if scheme.is_empty() {
        return None;
    }
    if scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.') {
        Some(scheme)
    } else {
        None
    }
}

// ─── Layer 2: memchr-accelerated scan for non-authority schemes ──────────────
//
// Strategy (same as linkify internals):
//   1. Use SIMD-accelerated `memchr` to jump to every `:` in the input.
//   2. At each `:`, look backwards to see if the preceding bytes spell a
//      known scheme (case-insensitive).
//   3. If matched, scan forward from after the `:` to find the URL body end
//      using a 256-byte lookup table + balanced-paren tracking.
//
// This makes the scan proportional to the number of `:` characters in the
// input, not to the total byte count — orders of magnitude faster on large
// inputs that contain few colons.

fn collect_extra_schemes(input: &str, out: &mut Vec<ExtractedHyperlink>) {
    let bytes = input.as_bytes();
    let mut skip_until: usize = 0;

    for colon_pos in memchr_iter(b':', bytes) {
        if colon_pos < skip_until {
            continue;
        }

        if let Some(scheme) = match_scheme_before_colon(bytes, colon_pos) {
            let scheme_start = colon_pos - scheme.len();
            let body_start = colon_pos + 1;
            let body_end = find_body_end(bytes, body_start);

            let url_len = body_end - scheme_start;
            if body_end > body_start && url_len <= MAX_URL_LENGTH {
                if !range_already_covered(out, scheme_start, body_end) {
                    out.push(ExtractedHyperlink {
                        url: input[scheme_start..body_end].to_string(),
                        scheme: scheme.to_string(),
                        byte_offset_start: scheme_start,
                        byte_offset_end: body_end,
                    });
                }
                skip_until = body_end;
            }
        }
    }
}

/// At a `:` position, check if the bytes immediately before it spell one of
/// the known extra schemes (case-insensitive) with a word boundary before the
/// scheme.  Without the boundary check, input like `xdata:...` would falsely
/// match the `data` scheme.
fn match_scheme_before_colon(bytes: &[u8], colon: usize) -> Option<&'static str> {
    for &scheme in EXTRA_SCHEMES {
        let slen = scheme.len();
        if colon >= slen {
            let scheme_start = colon - slen;
            let candidate = &bytes[scheme_start..colon];
            if candidate.eq_ignore_ascii_case(scheme.as_bytes())
                && (scheme_start == 0 || !bytes[scheme_start - 1].is_ascii_alphanumeric())
            {
                return Some(scheme);
            }
        }
    }
    None
}

fn range_already_covered(existing: &[ExtractedHyperlink], start: usize, end: usize) -> bool {
    existing
        .iter()
        .rev()
        .any(|h| h.byte_offset_start <= start && h.byte_offset_end >= end)
}

/// Scan forward from `start` to find where the URL body ends.
/// Uses a const lookup table for O(1) byte classification and tracks
/// balanced parentheses/brackets.
fn find_body_end(bytes: &[u8], start: usize) -> usize {
    let limit = bytes.len().min(start + MAX_URL_LENGTH);
    let mut pos = start;
    let mut paren_depth: i32 = 0;
    let mut bracket_depth: i32 = 0;

    while pos < limit {
        let b = bytes[pos];
        match b {
            b' ' | b'\t' | b'\n' | b'\r' | 0x0C | 0x0B => break,
            b'"' | b'\'' | b'<' | b'>' | b'`' | b'{' | b'}' | b'|' | b'\\' | b'^' => break,

            b'(' => {
                paren_depth += 1;
                pos += 1;
            }
            b')' if paren_depth > 0 => {
                paren_depth -= 1;
                pos += 1;
            }
            b')' => break,

            b'[' => {
                bracket_depth += 1;
                pos += 1;
            }
            b']' if bracket_depth > 0 => {
                bracket_depth -= 1;
                pos += 1;
            }
            b']' => break,

            b'%' if pos + 2 < limit
                && bytes[pos + 1].is_ascii_hexdigit()
                && bytes[pos + 2].is_ascii_hexdigit() =>
            {
                pos += 3;
            }

            _ if URL_BYTE_TABLE[b as usize] => {
                pos += 1;
            }
            _ => break,
        }
    }

    // Strip trailing punctuation that is typically sentence-level, not part of the URL
    while pos > start {
        match bytes[pos - 1] {
            b'.' | b',' | b';' | b':' | b'!' | b'?' => pos -= 1,
            _ => break,
        }
    }

    pos
}
