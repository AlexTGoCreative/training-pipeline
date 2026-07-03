//! Additional-actions (/AA) trigger-key richness and embedded-file naming
//! signals (category = "action_richness")
//!
//! `engineering::pdf::object`'s `form_objects` section only reports whether a
//! form field has ANY additional action (`has_form_actions`); it doesn't
//! break down WHICH of the 12 canonical /AA trigger keys are in play, which
//! is meaningfully different between an innocuous "format on blur" field and
//! a field wired to execute on document-open/close/print. Also adds
//! executable-extension and metadata-completeness checks on embedded files
//! (`objects.embedded_files` only reports size/mime/checksum stats today).

use crate::extractor::FeatureVector;
use argus_parser::PDFData;

/// Canonical PDF /AA trigger keys: E(nter)/X(it)/U(p)/D(own)/Fo(cus)/Bl(ur) on
/// annotations; O(pen)/C(lose) on pages; W(ill)S(ave)/DS/WP/DP on documents;
/// K(eystroke)/F(ormat)/V(alidate)/C(alculate) on form fields.
const TRIGGER_KEYS: &[&str] = &["E", "X", "U", "D", "Fo", "Bl", "O", "C", "K", "F", "V", "WC"];

const EXEC_EXTENSIONS: &[&str] = &[
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".wsf", ".scr", ".pif", ".com", ".jar", ".hta",
];

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(20);
    let form_objects = pdf.objects.form_objects.as_deref().unwrap_or(&[]);
    let embedded_files = pdf.objects.embedded_files.as_deref().unwrap_or(&[]);

    let mut trigger_counts = [0usize; TRIGGER_KEYS.len()];
    let mut forms_with_multiple_triggers = 0usize;

    for fo in form_objects {
        let actions = fo.actions.as_deref().unwrap_or(&[]);
        let mut hits_this_form = 0usize;
        for action_key in actions {
            if let Some(i) = TRIGGER_KEYS.iter().position(|k| k.eq_ignore_ascii_case(action_key)) {
                trigger_counts[i] += 1;
                hits_this_form += 1;
            }
        }
        if hits_this_form > 1 { forms_with_multiple_triggers += 1; }
    }
    let total_trigger_hits: usize = trigger_counts.iter().sum();

    for (key, count) in TRIGGER_KEYS.iter().zip(trigger_counts.iter()) {
        features.push_owned(format!("action_richness.extract_trigger_keys.{}_count", key.to_lowercase()), *count as f64);
    }
    let unique_trigger_key_diversity = trigger_counts.iter().filter(|&&c| c > 0).count() as f64;
    let avg_triggers_per_form = if form_objects.is_empty() { 0.0 } else { total_trigger_hits as f64 / form_objects.len() as f64 };

    features.push("action_richness.extract_trigger_keys.total_hits", total_trigger_hits as f64);
    features.push("action_richness.extract_trigger_keys.forms_with_multiple_triggers", forms_with_multiple_triggers as f64);
    features.push("action_richness.extract_trigger_keys.unique_trigger_key_diversity", unique_trigger_key_diversity);
    features.push("action_richness.extract_trigger_keys.avg_triggers_per_form", avg_triggers_per_form);

    let exec_name_count = embedded_files.iter()
        .filter(|ef| {
            ef.name.as_deref()
                .map(|n| {
                    let lower = n.to_lowercase();
                    EXEC_EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
                })
                .unwrap_or(false)
        })
        .count() as f64;
    let has_creation_date_count = embedded_files.iter()
        .filter(|ef| ef.creation_date.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false))
        .count() as f64;
    let has_modification_date_count = embedded_files.iter()
        .filter(|ef| ef.modification_date.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false))
        .count() as f64;
    let has_relationship_count = embedded_files.iter()
        .filter(|ef| ef.relationship.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false))
        .count() as f64;

    features.push("action_richness.extract_embedded_file_signals.exec_extension_count", exec_name_count);
    features.push("action_richness.extract_embedded_file_signals.has_exec_extension", if exec_name_count > 0.0 { 1.0 } else { 0.0 });
    features.push("action_richness.extract_embedded_file_signals.has_creation_date_count", has_creation_date_count);
    features.push("action_richness.extract_embedded_file_signals.has_modification_date_count", has_modification_date_count);
    features.push("action_richness.extract_embedded_file_signals.has_relationship_count", has_relationship_count);

    features
}
