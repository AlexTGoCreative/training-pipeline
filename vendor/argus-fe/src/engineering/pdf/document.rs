//! Document-level PDF feature extraction (category = "document")

use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::math;

fn version_code(v: &str) -> f64 {
    match v {
        "1.0" => 1.0, "1.1" => 2.0, "1.2" => 3.0, "1.3" => 4.0, "1.4" => 5.0,
        "1.5" => 6.0, "1.6" => 7.0, "1.7" => 8.0, "2.0" => 9.0, _ => 0.0,
    }
}

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(11);
    let doc = &pdf.document;

    let version_str = doc.version.as_deref().unwrap_or("");
    let page_count = doc.page_count.unwrap_or(0) as f64;
    let object_count = doc.object_count.unwrap_or(0) as f64;
    let max_object_id = doc.max_object_id.unwrap_or(0) as f64;

    features.push("document.document_info.is_encrypted", if doc.is_encrypted.unwrap_or(false) { 1.0 } else { 0.0 });
    features.push("document.document_info.is_high_page_count", if page_count > 100.0 { 1.0 } else { 0.0 });
    features.push("document.document_info.max_object_id", max_object_id);
    features.push("document.document_info.max_object_id_log", math::log_f64(max_object_id + 1.0, 10.0));
    features.push("document.document_info.object_count", object_count);
    features.push("document.document_info.object_count_log", math::log_f64(object_count + 1.0, 10.0));
    features.push("document.document_info.object_id_density", if max_object_id > 0.0 { object_count / max_object_id } else { 0.0 });
    features.push("document.document_info.page_count", page_count);
    features.push("document.document_info.page_count_log", math::log_f64(page_count + 1.0, 10.0));
    features.push("document.document_info.page_to_object_ratio", if object_count > 0.0 { page_count / object_count } else { 0.0 });
    features.push("document.document_info.version", version_code(version_str));

    features
}
