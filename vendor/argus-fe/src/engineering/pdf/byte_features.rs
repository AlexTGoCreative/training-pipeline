//! PDF-specific byte feature wrapper (delegates to the generic extractor)

use crate::extractor::FeatureVector;
use argus_parser::ParseResult;

pub fn extract(result: &ParseResult) -> FeatureVector {
    crate::engineering::byte_features::extract(result)
}
