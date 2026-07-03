//! Deep metadata temporal and consistency analysis (category = "metadata_consistency")

use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::encoding;

const REFERENCE_YEAR: u32 = 2026;

/// Find "D:" anywhere in the string (like Python's `_PDF_DATE_RE.search()`),
/// then parse the 4-digit year that follows.
fn find_d_prefix(s: &str) -> Option<&str> {
    s.find("D:").map(|i| &s[i + 2..])
}

fn parse_pdf_year(date_str: &str) -> Option<u32> {
    let digits = find_d_prefix(date_str.trim())?;
    let digits = digits.trim_start();
    if digits.len() >= 4 {
        digits[..4].parse::<u32>().ok()
    } else {
        None
    }
}

fn parse_pdf_ordinal(date_str: &str) -> Option<i64> {
    let digits = find_d_prefix(date_str.trim())?;
    let digits = digits.trim_start();
    if digits.len() < 4 { return None; }
    let year = digits[..4].parse::<i64>().ok()?;
    let month = if digits.len() >= 6 { digits[4..6].parse::<i64>().unwrap_or(1).clamp(1, 12) } else { 1 };
    let day   = if digits.len() >= 8 { digits[6..8].parse::<i64>().unwrap_or(1).clamp(1, 31) } else { 1 };
    Some(year * 10000 + month * 100 + day)
}

fn has_version_re(s: &str) -> bool {
    s.chars().any(|c| c.is_ascii_digit())
}

fn has_xml_ns(k: &str) -> bool {
    let colon_pos = k.find(':');
    colon_pos.is_some() && !k.contains("://")
}

fn token_count(val: &str) -> usize {
    val.split(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '/')
        .filter(|t| !t.is_empty())
        .count()
}

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(32);
    let meta = &pdf.metadata;

    // ── extract_date_features ──
    {
        let creation_str = meta.creation_date.as_deref().unwrap_or("");
        let mod_str      = meta.modification_date.as_deref().unwrap_or("");

        let creation_year = parse_pdf_year(creation_str);
        let mod_year      = parse_pdf_year(mod_str);
        let creation_ord  = if creation_str.is_empty() { None } else { parse_pdf_ordinal(creation_str) };
        let mod_ord       = if mod_str.is_empty() { None } else { parse_pdf_ordinal(mod_str) };

        let (date_delta_days_approx, date_delta_negative, dates_identical) = match (creation_ord, mod_ord) {
            (Some(c), Some(m)) => {
                let delta = m - c;
                (delta as f64, if delta < 0 { 1.0 } else { 0.0 }, if delta == 0 { 1.0 } else { 0.0 })
            }
            _ => (0.0, 0.0, 0.0)
        };

        features.push("metadata_consistency.extract_date_features.creation_date_valid",
            if creation_year.is_some() { 1.0 } else { 0.0 });
        features.push("metadata_consistency.extract_date_features.creation_year",
            creation_year.unwrap_or(0) as f64);
        features.push("metadata_consistency.extract_date_features.date_delta_days_approx", date_delta_days_approx);
        features.push("metadata_consistency.extract_date_features.date_delta_negative", date_delta_negative);
        features.push("metadata_consistency.extract_date_features.dates_identical", dates_identical);
        features.push("metadata_consistency.extract_date_features.has_future_creation_date",
            if creation_year.map(|y| y > REFERENCE_YEAR).unwrap_or(false) { 1.0 } else { 0.0 });
        features.push("metadata_consistency.extract_date_features.has_future_modification_date",
            if mod_year.map(|y| y > REFERENCE_YEAR).unwrap_or(false) { 1.0 } else { 0.0 });
        features.push("metadata_consistency.extract_date_features.has_very_old_creation_date",
            if creation_year.map(|y| y < 1990).unwrap_or(false) { 1.0 } else { 0.0 });
        features.push("metadata_consistency.extract_date_features.modification_date_valid",
            if mod_year.is_some() { 1.0 } else { 0.0 });
        features.push("metadata_consistency.extract_date_features.modification_year",
            mod_year.unwrap_or(0) as f64);
    }

    // ── extract_field_consistency ──
    {
        let fields: [Option<&str>; 8] = [
            meta.title.as_deref(), meta.author.as_deref(),
            meta.subject.as_deref(), meta.keywords.as_deref(),
            meta.creator.as_deref(), meta.producer.as_deref(),
            meta.creation_date.as_deref(), meta.modification_date.as_deref(),
        ];
        let present_count = fields.iter().filter(|v| v.map(|s| !s.trim().is_empty()).unwrap_or(false)).count();

        // Compare creator and producer via murmurhash — fix Python bug (uses string comparison not hash)
        let has_same = match (meta.creator.as_deref(), meta.producer.as_deref()) {
            (Some(c), Some(p)) if !c.is_empty() && !p.is_empty() => {
                let c_hash = encoding::murmurhash_str(&c.to_lowercase(), 1024);
                let p_hash = encoding::murmurhash_str(&p.to_lowercase(), 1024);
                if c_hash == p_hash { 1.0 } else { 0.0 }
            }
            _ => 0.0,
        };

        let custom = meta.custom_metadata.as_ref();
        let custom_count = custom.map(|m| m.len()).unwrap_or(0);
        let xml_style_count = custom.map(|m| m.keys().filter(|k| has_xml_ns(k)).count()).unwrap_or(0);

        features.push("metadata_consistency.extract_field_consistency.all_fields_present", if present_count == 8 { 1.0 } else { 0.0 });
        features.push("metadata_consistency.extract_field_consistency.custom_key_count", custom_count as f64);
        features.push("metadata_consistency.extract_field_consistency.fields_present_count", present_count as f64);
        features.push("metadata_consistency.extract_field_consistency.has_both_creator_producer",
            if meta.creator.as_deref().map(|s| !s.is_empty()).unwrap_or(false)
            && meta.producer.as_deref().map(|s| !s.is_empty()).unwrap_or(false) { 1.0 } else { 0.0 });
        features.push("metadata_consistency.extract_field_consistency.has_creator_only",
            if meta.creator.as_deref().map(|s| !s.is_empty()).unwrap_or(false)
            && !meta.producer.as_deref().map(|s| !s.is_empty()).unwrap_or(false) { 1.0 } else { 0.0 });
        features.push("metadata_consistency.extract_field_consistency.has_custom_metadata", if custom_count > 0 { 1.0 } else { 0.0 });
        features.push("metadata_consistency.extract_field_consistency.has_producer_only",
            if meta.producer.as_deref().map(|s| !s.is_empty()).unwrap_or(false)
            && !meta.creator.as_deref().map(|s| !s.is_empty()).unwrap_or(false) { 1.0 } else { 0.0 });
        features.push("metadata_consistency.extract_field_consistency.has_same_creator_producer", has_same);
        features.push("metadata_consistency.extract_field_consistency.has_xml_style_custom_keys",
            if xml_style_count > 0 { 1.0 } else { 0.0 });
        features.push("metadata_consistency.extract_field_consistency.metadata_completeness_ratio", present_count as f64 / 8.0);
        features.push("metadata_consistency.extract_field_consistency.no_fields_present", if present_count == 0 { 1.0 } else { 0.0 });
        features.push("metadata_consistency.extract_field_consistency.xml_style_key_count", xml_style_count as f64);
    }

    // ── extract_string_lengths ──
    {
        let slen = |v: Option<&str>| -> usize {
            v.map(|s| s.trim().chars().count()).unwrap_or(0)
        };
        let stok = |v: Option<&str>| -> usize {
            v.map(|s| token_count(s.trim())).unwrap_or(0)
        };

        let total_len = slen(meta.title.as_deref()) + slen(meta.author.as_deref())
            + slen(meta.subject.as_deref()) + slen(meta.keywords.as_deref())
            + slen(meta.creator.as_deref()) + slen(meta.producer.as_deref());

        features.push("metadata_consistency.extract_string_lengths.author_length", slen(meta.author.as_deref()) as f64);
        features.push("metadata_consistency.extract_string_lengths.author_token_count", stok(meta.author.as_deref()) as f64);
        features.push("metadata_consistency.extract_string_lengths.creator_length", slen(meta.creator.as_deref()) as f64);
        features.push("metadata_consistency.extract_string_lengths.creator_version_present",
            if meta.creator.as_deref().map(has_version_re).unwrap_or(false) { 1.0 } else { 0.0 });
        features.push("metadata_consistency.extract_string_lengths.keyword_token_count", stok(meta.keywords.as_deref()) as f64);
        features.push("metadata_consistency.extract_string_lengths.keywords_length", slen(meta.keywords.as_deref()) as f64);
        features.push("metadata_consistency.extract_string_lengths.producer_length", slen(meta.producer.as_deref()) as f64);
        features.push("metadata_consistency.extract_string_lengths.producer_version_present",
            if meta.producer.as_deref().map(has_version_re).unwrap_or(false) { 1.0 } else { 0.0 });
        features.push("metadata_consistency.extract_string_lengths.subject_length", slen(meta.subject.as_deref()) as f64);
        features.push("metadata_consistency.extract_string_lengths.title_length", slen(meta.title.as_deref()) as f64);
        features.push("metadata_consistency.extract_string_lengths.title_token_count", stok(meta.title.as_deref()) as f64);
        features.push("metadata_consistency.extract_string_lengths.total_standard_field_length", total_len as f64);
    }

    features
}
