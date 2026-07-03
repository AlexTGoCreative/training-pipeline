//! Metadata-level PDF feature extraction (category = "metadata")

use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::encoding;

const NUM_MURMURHASH_BINS: u32 = 16;

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(18);
    let meta = &pdf.metadata;

    let clean = |s: &str| -> String { s.trim().to_string() };
    let title    = clean(meta.title.as_deref().unwrap_or(""));
    let author   = clean(meta.author.as_deref().unwrap_or(""));
    let subject  = clean(meta.subject.as_deref().unwrap_or(""));
    let keywords = clean(meta.keywords.as_deref().unwrap_or(""));
    let creator  = clean(meta.creator.as_deref().unwrap_or(""));
    let producer = clean(meta.producer.as_deref().unwrap_or(""));
    let creation_date     = clean(meta.creation_date.as_deref().unwrap_or(""));
    let modification_date = clean(meta.modification_date.as_deref().unwrap_or(""));

    let has_title             = if !title.is_empty()             { 1.0_f64 } else { 0.0 };
    let has_author            = if !author.is_empty()            { 1.0_f64 } else { 0.0 };
    let has_subject           = if !subject.is_empty()           { 1.0_f64 } else { 0.0 };
    let has_keywords          = if !keywords.is_empty()          { 1.0_f64 } else { 0.0 };
    let has_creator           = if !creator.is_empty()           { 1.0_f64 } else { 0.0 };
    let has_producer          = if !producer.is_empty()          { 1.0_f64 } else { 0.0 };
    let has_creation_date     = if !creation_date.is_empty()     { 1.0_f64 } else { 0.0 };
    let has_modification_date = if !modification_date.is_empty() { 1.0_f64 } else { 0.0 };

    let custom_metadata_count = meta.custom_metadata.as_ref().map_or(0, |m| m.len());

    let creator_bin = if !creator.is_empty() {
        encoding::murmurhash_str(&creator.to_lowercase(), NUM_MURMURHASH_BINS) as f64
    } else {
        0.0
    };
    let producer_bin = if !producer.is_empty() {
        encoding::murmurhash_str(&producer.to_lowercase(), NUM_MURMURHASH_BINS) as f64
    } else {
        0.0
    };

    features.push("metadata.extract_metadata_info.author_length", author.chars().count() as f64);
    features.push("metadata.extract_metadata_info.creator_bin", creator_bin);
    features.push("metadata.extract_metadata_info.creator_length", creator.chars().count() as f64);
    features.push("metadata.extract_metadata_info.custom_metadata_count", custom_metadata_count as f64);
    features.push("metadata.extract_metadata_info.has_author", has_author);
    features.push("metadata.extract_metadata_info.has_creation_date", has_creation_date);
    features.push("metadata.extract_metadata_info.has_creator", has_creator);
    features.push("metadata.extract_metadata_info.has_custom_metadata", if custom_metadata_count > 0 { 1.0 } else { 0.0 });
    features.push("metadata.extract_metadata_info.has_keywords", has_keywords);
    features.push("metadata.extract_metadata_info.has_modification_date", has_modification_date);
    features.push("metadata.extract_metadata_info.has_producer", has_producer);
    features.push("metadata.extract_metadata_info.has_subject", has_subject);
    features.push("metadata.extract_metadata_info.has_title", has_title);
    features.push("metadata.extract_metadata_info.producer_bin", producer_bin);
    features.push("metadata.extract_metadata_info.producer_length", producer.chars().count() as f64);
    features.push("metadata.extract_metadata_info.title_length", title.chars().count() as f64);
    features.push(
        "metadata.extract_metadata_info.total_fields_present",
        has_title + has_author + has_subject + has_keywords
            + has_creator + has_producer + has_creation_date + has_modification_date,
    );

    features
}
