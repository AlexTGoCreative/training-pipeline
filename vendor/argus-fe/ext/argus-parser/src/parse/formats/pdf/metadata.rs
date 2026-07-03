//! PDF metadata extractor
//!
//! Extracts standard document metadata from the PDF Info dictionary (§14.3.3).
//! Accepts the `PdfFile` already produced by `pdf_collector` so no
//! second parse or heap copy of the file buffer is needed.

use std::fmt::Write as FmtWrite;

use crate::types::pdf::metadata::MetadataInfo;
use crate::parse::errors::{BinaryComponent, ErrorCollector, collect_component_part};
use super::shared::PdfFile;

/// Standard Info-dictionary key names (PDF spec §14.3.3).
/// Used to identify non-standard / custom keys.
const STANDARD_INFO_KEYS: &[&str] = &[
    "Title", "Author", "Subject", "Keywords",
    "Creator", "Producer", "CreationDate", "ModDate", "Trapped",
];

/// Extract PDF metadata from the Info dictionary.
///
/// Accepts the `PdfFile` already produced by the collector (no second
/// parse, no heap copy).  `pdf_data` is the raw mmap slice; it is used only
/// to locate the Info indirect reference for custom-key extraction.
///
/// Returns `None` (not an error) when the document has no Info dictionary.
/// Panics are caught and reported to `error_collector`.
pub fn extract_metadata(
    file: Option<&PdfFile<'_>>,
    pdf_data: &[u8],
    error_collector: &mut ErrorCollector,
) -> Option<MetadataInfo> {
    collect_component_part(BinaryComponent::PDFMetadata, error_collector, || {
        extract_metadata_impl(file?, pdf_data)
    })
}

/// Internal implementation – returns `None` when the Info dict is absent.
fn extract_metadata_impl(file: &PdfFile<'_>, pdf_data: &[u8]) -> Option<MetadataInfo> {
    let info = file.trailer.info_dict.as_ref()?;

    // ── Standard fields ──────────────────────────────────────────────────────
    // Each PdfString is decoded to a String via `to_string_lossy()` which
    // handles arbitrary byte encodings (PDF-DocEncoding, UTF-16BE, etc.).
    let title             = info.title.as_ref().map(|s| s.to_string_lossy());
    let author            = info.author.as_ref().map(|s| s.to_string_lossy());
    let subject           = info.subject.as_ref().map(|s| s.to_string_lossy());
    let keywords          = info.keywords.as_ref().map(|s| s.to_string_lossy());
    let creator           = info.creator.as_ref().map(|s| s.to_string_lossy());
    let producer          = info.producer.as_ref().map(|s| s.to_string_lossy());
    let creation_date     = info.creation_date.as_ref().map(format_date);
    let modification_date = info.mod_date.as_ref().map(format_date);

    // ── Custom (non-standard) fields ─────────────────────────────────────────
    // `InfoDict` only exposes the standard spec keys; unknown keys are silently
    // dropped during deserialization.  To capture them we locate the Info
    // indirect reference from the raw trailer dict, then ask the *already-built*
    // resolver inside `file` to read that single object.  No second xref parse
    // is performed – only the one object's bytes are re-read.
    let custom_metadata = extract_custom_metadata(file, pdf_data);

    Some(MetadataInfo {
        title,
        author,
        subject,
        keywords,
        creator,
        producer,
        creation_date,
        modification_date,
        custom_metadata,
    })
}

/// Attempt to extract non-standard keys from the raw Info dictionary.
///
/// Steps:
/// 1. Parse the raw trailer dictionary once (via `Backend`) to obtain the
///    `PlainRef` for the Info indirect object.
/// 2. Resolve that ref through `file.resolver()` – this reuses the xref index
///    already cached inside `file`; only the Info object's bytes are read.
///
/// By delegating resolution to pdf-rs, the correct
/// `start_offset + object_pos` arithmetic is handled internally, avoiding the
/// potential bug where the two values were added together at call-site level.
///
/// Returns `None` when:
/// - the trailer has no "Info" entry,
/// - the "Info" value is not an indirect reference,
/// - the referenced object cannot be located or parsed.
///
/// Returns `None` instead of `Some(empty_map)` so the JSON field stays `null`.
fn extract_custom_metadata(
    file: &PdfFile<'_>,
    pdf_data: &[u8],
) -> Option<std::collections::HashMap<String, String>> {
    use pdf::backend::Backend;
    use pdf::object::{NoResolve, Resolve};
    use pdf::primitive::Primitive;

    // ── Step 1: obtain the Info PlainRef from the raw trailer ─────────────────
    // We parse the trailer dict once using the lightweight `Backend` API (no
    // heap copy).  The xref table returned here is discarded immediately; we
    // only care about the trailer "Info" entry.
    let start_offset = pdf_data.locate_start_offset().ok()?;
    let (_, trailer_dict) =
        pdf_data.read_xref_table_and_trailer(start_offset, &NoResolve).ok()?;

    let info_ref = match trailer_dict.get("Info")? {
        Primitive::Reference(r) => *r,
        _ => return None,
    };

    // ── Step 2: resolve via the cached xref already inside `file` ────────────
    // `file.resolver().resolve(info_ref)` looks up `info_ref.id` in the xref
    // table that was built during the initial `FileOptions::uncached().load()`
    // call in `pdf_collector`.  pdf-rs internally applies the correct
    // `start_offset + object_pos` arithmetic, so there is no risk of an
    // incorrect double-offset.
    let resolver = file.resolver();
    let prim = resolver.resolve(info_ref).ok()?;

    let dict = match prim {
        Primitive::Dictionary(d) => d,
        _ => return None,
    };

    // Keep only the keys that are NOT standard Info fields.
    let custom: std::collections::HashMap<String, String> = dict
        .iter()
        .filter(|(k, _)| !STANDARD_INFO_KEYS.contains(&k.as_str()))
        .filter_map(|(k, v)| {
            let value = match v {
                Primitive::String(s)   => s.to_string_lossy(),
                Primitive::Name(n)     => n.as_str().to_owned(),
                Primitive::Integer(i)  => i.to_string(),
                Primitive::Number(n)   => n.to_string(),
                Primitive::Boolean(b)  => b.to_string(),
                _ => return None,
            };
            Some((k.as_str().to_owned(), value))
        })
        .collect();

    if custom.is_empty() { None } else { Some(custom) }
}

/// Format a `pdf::primitive::Date` as an ISO 8601 timestamp string.
///
/// Output format: `"YYYY-MM-DDTHH:MM:SSZ"` (UTC) or
///                `"YYYY-MM-DDTHH:MM:SS±HH:MM"` (with timezone offset).
///
/// A single `String::with_capacity(25)` is allocated and filled with two
/// `write!` calls – no intermediate Strings are created.
fn format_date(date: &pdf::primitive::Date) -> String {
    use pdf::primitive::TimeRel;

    // Maximum: "YYYY-MM-DDTHH:MM:SS+HH:MM" = 25 chars
    let mut s = String::with_capacity(25);

    // Writing to a `String` via `fmt::Write` cannot fail.
    let _ = write!(
        s,
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        date.year, date.month, date.day,
        date.hour, date.minute, date.second
    );

    match date.rel {
        TimeRel::Universal => s.push('Z'),
        TimeRel::Later     => { let _ = write!(s, "+{:02}:{:02}", date.tz_hour, date.tz_minute); }
        TimeRel::Earlier   => { let _ = write!(s, "-{:02}:{:02}", date.tz_hour, date.tz_minute); }
    }

    s
}
