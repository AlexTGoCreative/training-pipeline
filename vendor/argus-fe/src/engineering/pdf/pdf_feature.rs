//! Master PDF feature coordinator.
//!
//! Calls all sub-extractors in strict alphabetical order.

use crate::extractor::FeatureVector;
use argus_parser::{ParseResult, PDFData};

pub fn extract(result: &ParseResult, pdf: &PDFData) -> FeatureVector {
    let mut all = FeatureVector::with_capacity(700);

    // All extractors in alphabetical order
    all.extend(super::action_content::extract(pdf));
    all.extend(super::actions::extract(pdf));
    all.extend(super::annotation_geometry::extract(pdf));
    all.extend(super::annotations::extract(pdf));
    all.extend(super::byte_features::extract(result));
    all.extend(super::cross_domain::extract(pdf));
    all.extend(super::document::extract(pdf));
    all.extend(super::font_descriptor::extract(pdf));
    all.extend(super::fonts::extract(pdf));
    all.extend(super::image_deep::extract(pdf));
    all.extend(super::images::extract(pdf));
    all.extend(super::metadata::extract(pdf));
    all.extend(super::metadata_consistency::extract(pdf));
    all.extend(super::object_relations::extract(pdf));
    all.extend(super::object::extract(pdf));
    all.extend(super::page_geometry::extract(pdf));
    all.extend(super::page_resources::extract(pdf));
    all.extend(super::structure::extract(pdf));
    all.extend(super::trailer::extract(pdf));
    all.extend(super::xref::extract(pdf));
    all.extend(super::xref_relations::extract(pdf));

    // Select the model-required prefix (293 features, exact selector.onnx
    // order, former-YARA slots zero-filled) from the internal feature set
    // built above.
    let mut all = crate::engineering::model_selection::select_pdf_required(all);

    // Append new parser-derived features after the required prefix. These are
    // not consumed by selector.onnx's TreeEnsembleClassifier (which only reads
    // its own trained-on column indices) but add richer signal for future
    // models / explainability.
    all.extend(super::hyperlinks::extract(result));
    all.extend(super::js_actions::extract(pdf));
    all.extend(super::filter_flags_ext::extract(pdf));
    all.extend(super::object_type_histogram::extract(pdf));
    all.extend(super::action_richness::extract(pdf));
    all.extend(super::page_resource_stats::extract(pdf));

    all
}
