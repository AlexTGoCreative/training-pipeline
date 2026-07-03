//! Cross-domain relational features (category = "cross_domain")

use std::collections::HashSet;

use crate::extractor::FeatureVector;
use argus_parser::PDFData;

const _EXEC_MIME_HINTS: &[&str] = &[
    "application/x-msdownload", "application/exe", "application/x-exe",
    "application/x-msdos-program", "application/x-sh", "application/x-bat",
    "application/x-powershell", "application/vnd.ms-excel.sheet.macroenabled",
    "application/vnd.ms-word.document.macroenabled",
];
const _OFFICE_MIME_HINTS: &[&str] = &[
    "officedocument", "msword", "excel", "powerpoint",
    "ms-excel", "ms-word", "opendocument",
];
const _PDF_MIME_HINTS: &[&str] = &["application/pdf", "pdf"];

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(40);

    // ── extract_annotation_action_overlap ──
    {
        let annotations = pdf.annotations.as_deref().unwrap_or(&[]);
        let actions = pdf.actions.as_deref().unwrap_or(&[]);

        let annot_with_action = annotations.iter()
            .filter(|a| a.action.is_some()).count();
        let annot_js_count = annotations.iter()
            .filter(|a| a.action.map(|s| s.to_lowercase().contains("javascript")).unwrap_or(false))
            .count();
        let annot_uri_count = annotations.iter()
            .filter(|a| a.action.map(|s| s.to_lowercase().contains("uri")).unwrap_or(false))
            .count();
        let action_total = actions.len();

        features.push("cross_domain.extract_annotation_action_overlap.action_total_count",      action_total as f64);
        features.push("cross_domain.extract_annotation_action_overlap.annot_action_ratio",
            if action_total > 0 { annot_with_action as f64 / action_total as f64 } else { 0.0 });
        features.push("cross_domain.extract_annotation_action_overlap.annot_js_count",   annot_js_count as f64);
        features.push("cross_domain.extract_annotation_action_overlap.annot_uri_count",  annot_uri_count as f64);
        features.push("cross_domain.extract_annotation_action_overlap.annot_with_action_count", annot_with_action as f64);
        features.push("cross_domain.extract_annotation_action_overlap.annotation_count", annotations.len() as f64);
    }

    // ── extract_density_ratios ──
    {
        let doc = &pdf.document;
        let page_count = doc.page_count.unwrap_or(0) as f64;
        let object_count = doc.object_count.unwrap_or(0) as f64;

        let font_count = pdf.fonts.as_deref().map_or(0, |f| f.len()) as f64;
        let image_count = pdf.images.as_deref().map_or(0, |i| i.len()) as f64;
        let annotation_count = pdf.annotations.as_deref().map_or(0, |a| a.len()) as f64;
        let action_count = pdf.actions.as_deref().map_or(0, |a| a.len()) as f64;
        let stream_count = pdf.objects.stream_objects.as_deref().map_or(0, |s| s.len()) as f64;
        let embedded_count = pdf.objects.embedded_files.as_deref().map_or(0, |e| e.len()) as f64;

        features.push("cross_domain.extract_density_ratios.action_count",     action_count);
        features.push("cross_domain.extract_density_ratios.action_per_page_ratio",
            if page_count > 0.0 { action_count / page_count } else { 0.0 });
        features.push("cross_domain.extract_density_ratios.annotation_count", annotation_count);
        features.push("cross_domain.extract_density_ratios.annotation_per_page_ratio",
            if page_count > 0.0 { annotation_count / page_count } else { 0.0 });
        features.push("cross_domain.extract_density_ratios.embedded_count",   embedded_count);
        features.push("cross_domain.extract_density_ratios.embedded_per_object_ratio",
            if object_count > 0.0 { embedded_count / object_count } else { 0.0 });
        features.push("cross_domain.extract_density_ratios.font_count",       font_count);
        features.push("cross_domain.extract_density_ratios.font_per_page_ratio",
            if page_count > 0.0 { font_count / page_count } else { 0.0 });
        features.push("cross_domain.extract_density_ratios.image_count",      image_count);
        features.push("cross_domain.extract_density_ratios.image_per_page_ratio",
            if page_count > 0.0 { image_count / page_count } else { 0.0 });
        features.push("cross_domain.extract_density_ratios.stream_count",     stream_count);
        features.push("cross_domain.extract_density_ratios.stream_per_object_ratio",
            if object_count > 0.0 { stream_count / object_count } else { 0.0 });
    }

    // ── extract_embedded_file_relationships ──
    {
        let embedded_files = pdf.objects.embedded_files.as_deref().unwrap_or(&[]);
        let annotations = pdf.annotations.as_deref().unwrap_or(&[]);

        let mut has_pdf_embedded: f64 = 0.0;
        let mut has_office_embedded: f64 = 0.0;
        let mut has_executable_embedded: f64 = 0.0;

        for ef in embedded_files {
            let mime = ef.mime_type.as_deref().unwrap_or("").to_lowercase();
            let name = ef.name.as_deref().unwrap_or("").to_lowercase();

            if _EXEC_MIME_HINTS.iter().any(|&h| mime.contains(h))   { has_executable_embedded = 1.0; }
            if _OFFICE_MIME_HINTS.iter().any(|&h| mime.contains(h)) { has_office_embedded = 1.0; }
            if _PDF_MIME_HINTS.iter().any(|&h| mime.contains(h))    { has_pdf_embedded = 1.0; }

            if mime.is_empty() {
                if [".exe",".bat",".cmd",".ps1",".js",".vbs",".scr"].iter().any(|e| name.ends_with(e)) {
                    has_executable_embedded = 1.0;
                }
                if [".docm",".xlsm",".pptm",".doc",".xls",".ppt"].iter().any(|e| name.ends_with(e)) {
                    has_office_embedded = 1.0;
                }
            }
        }

        let fileattach_annot_count = annotations.iter()
            .filter(|a| a.subtype.map(|s| s.eq_ignore_ascii_case("fileattachment")).unwrap_or(false))
            .count();

        features.push("cross_domain.extract_embedded_file_relationships.embedded_annot_delta",
            (embedded_files.len() as isize - fileattach_annot_count as isize).unsigned_abs() as f64);
        features.push("cross_domain.extract_embedded_file_relationships.embedded_count",          embedded_files.len() as f64);
        features.push("cross_domain.extract_embedded_file_relationships.fileattach_annot_count",  fileattach_annot_count as f64);
        features.push("cross_domain.extract_embedded_file_relationships.has_executable_embedded", has_executable_embedded);
        features.push("cross_domain.extract_embedded_file_relationships.has_office_embedded",     has_office_embedded);
        features.push("cross_domain.extract_embedded_file_relationships.has_pdf_embedded",        has_pdf_embedded);
    }

    // ── extract_form_action_overlap ──
    {
        let form_objects = pdf.objects.form_objects.as_deref().unwrap_or(&[]);
        let form_count = form_objects.len();
        let forms_with_actions = form_objects.iter()
            .filter(|f| f.actions.as_deref().map(|a| !a.is_empty()).unwrap_or(false))
            .count();
        let signature_field_count = form_objects.iter()
            .filter(|f| f.field_type.as_deref().map(|t| t.eq_ignore_ascii_case("sig")).unwrap_or(false))
            .count();
        let total_field_count = form_objects.iter()
            .filter(|f| f.field_name.as_deref().map(|n| !n.is_empty()).unwrap_or(false))
            .count();

        features.push("cross_domain.extract_form_action_overlap.form_action_ratio",
            if form_count > 0 { forms_with_actions as f64 / form_count as f64 } else { 0.0 });
        features.push("cross_domain.extract_form_action_overlap.form_count",              form_count as f64);
        features.push("cross_domain.extract_form_action_overlap.form_field_count",        total_field_count as f64);
        features.push("cross_domain.extract_form_action_overlap.forms_with_actions_count",forms_with_actions as f64);
        features.push("cross_domain.extract_form_action_overlap.signature_field_count",   signature_field_count as f64);
    }

    // ── extract_js_consistency ──
    {
        let js_objs = pdf.objects.javascript_objects.as_deref().unwrap_or(&[]);
        let js_obj_count = js_objs.len();

        let actions = pdf.actions.as_deref().unwrap_or(&[]);
        let js_actions: Vec<_> = actions.iter()
            .filter(|a| a.action_subtype.as_deref()
                .map(|s| s.eq_ignore_ascii_case("javascript")).unwrap_or(false))
            .collect();
        let js_action_count = js_actions.len();

        let max_js = js_obj_count.max(js_action_count);
        let obj_ids: HashSet<u32> = js_objs.iter().filter_map(|j| j.object_id).collect();
        let act_ids: HashSet<u32> = js_actions.iter().filter_map(|a| a.object_id).collect();

        features.push("cross_domain.extract_js_consistency.js_action_count", js_action_count as f64);
        features.push("cross_domain.extract_js_consistency.js_discrepancy",
            (js_obj_count as isize - js_action_count as isize).unsigned_abs() as f64);
        features.push("cross_domain.extract_js_consistency.js_discrepancy_ratio",
            if max_js > 0 { (js_obj_count as isize - js_action_count as isize).unsigned_abs() as f64 / max_js as f64 } else { 0.0 });
        features.push("cross_domain.extract_js_consistency.js_in_both_count",
            obj_ids.intersection(&act_ids).count() as f64);
        features.push("cross_domain.extract_js_consistency.js_obj_count",    js_obj_count as f64);
        features.push("cross_domain.extract_js_consistency.js_only_in_actions",
            act_ids.difference(&obj_ids).count() as f64);
        features.push("cross_domain.extract_js_consistency.js_only_in_objects",
            obj_ids.difference(&act_ids).count() as f64);
        features.push("cross_domain.extract_js_consistency.js_total",        (js_obj_count + js_action_count) as f64);
    }

    // ── extract_xref_object_consistency ──
    {
        let mut xref_in_use: usize = 0;
        let mut xref_compressed: usize = 0;
        for section in pdf.xref.sections.as_deref().unwrap_or(&[]) {
            for entry in section.entries.as_deref().unwrap_or(&[]) {
                if entry.in_use    { xref_in_use += 1; }
                if entry.compressed { xref_compressed += 1; }
            }
        }
        let doc_obj_count = pdf.document.object_count.unwrap_or(0) as usize;
        let delta = (xref_in_use as isize - doc_obj_count as isize).unsigned_abs();

        features.push("cross_domain.extract_xref_object_consistency.compressed_obj_share",
            if xref_in_use > 0 { xref_compressed as f64 / xref_in_use as f64 } else { 0.0 });
        features.push("cross_domain.extract_xref_object_consistency.doc_object_count",        doc_obj_count as f64);
        features.push("cross_domain.extract_xref_object_consistency.ghost_object_ratio",
            if doc_obj_count > 0 { delta as f64 / doc_obj_count as f64 } else { 0.0 });
        features.push("cross_domain.extract_xref_object_consistency.xref_in_use_entry_count", xref_in_use as f64);
        features.push("cross_domain.extract_xref_object_consistency.xref_obj_delta",          delta as f64);
        features.push("cross_domain.extract_xref_object_consistency.xref_obj_ratio",
            if doc_obj_count > 0 { xref_in_use as f64 / doc_obj_count as f64 } else { 0.0 });
    }

    features
}
