//! Annotation geometry feature extraction (category = "annotation_geometry")
//!
//! Spatial, flag-bit, and per-page density analysis of annotations.

use std::collections::{HashMap, HashSet};
use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::stats;

// Annotation flag bit positions
const FLAG_INVISIBLE:    u32 = 1 << 0;
const FLAG_HIDDEN:       u32 = 1 << 1;
const FLAG_PRINT:        u32 = 1 << 2;
const FLAG_NOVIEW:       u32 = 1 << 5;
const FLAG_READONLY:     u32 = 1 << 6;
const FLAG_LOCKED:       u32 = 1 << 7;
const FLAG_TOGGLENOVIEW: u32 = 1 << 8;

fn std_dev(values: &[f64]) -> f64 {
    if values.len() < 2 { return 0.0; }
    let avg = values.iter().sum::<f64>() / values.len() as f64;
    (values.iter().map(|v| (v - avg).powi(2)).sum::<f64>() / values.len() as f64).sqrt()
}

fn gini(values: &[f64]) -> f64 {
    if values.is_empty() { return 0.0; }
    let total: f64 = values.iter().sum();
    if total == 0.0 { return 0.0; }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = sorted.len() as f64;
    let rank_weighted: f64 = sorted.iter().enumerate().map(|(i, &v)| (i + 1) as f64 * v).sum();
    (2.0 * rank_weighted) / (n * total) - (n + 1.0) / n
}

fn f32_to_f64(v: f32) -> f64 {
    let json = serde_json::to_string(&v).unwrap_or_default();
    json.parse::<f64>().unwrap_or(v as f64)
}

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(35);
    let annotations = pdf.annotations.as_deref().unwrap_or(&[]);

    // ── extract_flag_bits ──
    {
        let mut flags_values: Vec<f64> = Vec::new();
        let mut invisible_count:    usize = 0;
        let mut hidden_count:       usize = 0;
        let mut print_count:        usize = 0;
        let mut noview_count:       usize = 0;
        let mut readonly_count:     usize = 0;
        let mut locked_count:       usize = 0;
        let mut togglenoview_count: usize = 0;
        let mut zero_flags_count:   usize = 0;

        for ann in annotations {
            let flags = ann.flags.unwrap_or(0);
            flags_values.push(flags as f64);
            if flags == 0            { zero_flags_count += 1; }
            if flags & FLAG_INVISIBLE    != 0 { invisible_count += 1; }
            if flags & FLAG_HIDDEN       != 0 { hidden_count += 1; }
            if flags & FLAG_PRINT        != 0 { print_count += 1; }
            if flags & FLAG_NOVIEW       != 0 { noview_count += 1; }
            if flags & FLAG_READONLY     != 0 { readonly_count += 1; }
            if flags & FLAG_LOCKED       != 0 { locked_count += 1; }
            if flags & FLAG_TOGGLENOVIEW != 0 { togglenoview_count += 1; }
        }

        let stealth_count = annotations.iter().filter(|a| {
            let f = a.flags.unwrap_or(0);
            (f & FLAG_INVISIBLE) != 0 || (f & FLAG_HIDDEN) != 0 || (f & FLAG_NOVIEW) != 0
        }).count();

        // Push in alphabetical order
        if !flags_values.is_empty() {
            features.push("annotation_geometry.extract_flag_bits.flags_avg", stats::avg_f64(&flags_values));
            features.push("annotation_geometry.extract_flag_bits.flags_max",
                flags_values.iter().cloned().fold(0.0_f64, f64::max));
            features.push("annotation_geometry.extract_flag_bits.flags_std", std_dev(&flags_values));
        } else {
            features.push("annotation_geometry.extract_flag_bits.flags_avg", 0.0);
            features.push("annotation_geometry.extract_flag_bits.flags_max", 0.0);
            features.push("annotation_geometry.extract_flag_bits.flags_std", 0.0);
        }
        features.push("annotation_geometry.extract_flag_bits.has_hidden_count",      hidden_count as f64);
        features.push("annotation_geometry.extract_flag_bits.has_invisible_count",   invisible_count as f64);
        features.push("annotation_geometry.extract_flag_bits.has_locked_count",      locked_count as f64);
        features.push("annotation_geometry.extract_flag_bits.has_noview_count",      noview_count as f64);
        features.push("annotation_geometry.extract_flag_bits.has_print_count",       print_count as f64);
        features.push("annotation_geometry.extract_flag_bits.has_readonly_count",    readonly_count as f64);
        features.push("annotation_geometry.extract_flag_bits.has_togglenoview_count", togglenoview_count as f64);
        features.push("annotation_geometry.extract_flag_bits.stealth_count",         stealth_count as f64);
        features.push("annotation_geometry.extract_flag_bits.zero_flags_count",      zero_flags_count as f64);
    }

    // ── extract_page_density ──
    {
        let mut page_counts: HashMap<u32, usize> = HashMap::new();
        let mut page_subtypes: HashMap<u32, HashSet<String>> = HashMap::new();
        let mut link_pages: HashSet<u32> = HashSet::new();
        let mut widget_pages: HashSet<u32> = HashSet::new();

        for ann in annotations {
            let pn = ann.page_number.unwrap_or(u32::MAX);
            *page_counts.entry(pn).or_insert(0) += 1;
            let subtypes_entry = page_subtypes.entry(pn).or_default();
            if let Some(st) = ann.subtype {
                let st_lower = st.trim().to_lowercase();
                if st_lower == "link" { link_pages.insert(pn); }
                if st_lower == "widget" { widget_pages.insert(pn); }
                subtypes_entry.insert(st_lower);
            }
        }

        let counts: Vec<f64> = page_counts.values().map(|&c| c as f64).collect();
        let type_diversities: Vec<f64> = page_subtypes.values().map(|s| s.len() as f64).collect();
        let multi_type_page_count = page_subtypes.values().filter(|s| s.len() > 1).count();

        // Compute all values
        let annotated_page_count = page_counts.len() as f64;
        let pages_with_link_count = link_pages.len() as f64;
        let pages_with_widget_count = widget_pages.len() as f64;
        let multi_type_page_count_f64 = multi_type_page_count as f64;

        let avg_per_page = if !counts.is_empty() { stats::avg_f64(&counts) } else { 0.0 };
        let std_per_page = if !counts.is_empty() { std_dev(&counts) } else { 0.0 };
        let max_per_page = if !counts.is_empty() { counts.iter().cloned().fold(0.0_f64, f64::max) } else { 0.0 };
        let page_density_gini = if !counts.is_empty() { gini(&counts) } else { 0.0 };

        let avg_type_diversity_per_page = if !type_diversities.is_empty() { 
            stats::avg_f64(&type_diversities) 
        } else { 0.0 };
        let max_type_diversity_per_page = if !type_diversities.is_empty() { 
            type_diversities.iter().cloned().fold(0.0_f64, f64::max) 
        } else { 0.0 };

        // Push in alphabetical order
        features.push("annotation_geometry.extract_page_density.annotated_page_count", annotated_page_count);
        features.push("annotation_geometry.extract_page_density.avg_per_page", avg_per_page);
        features.push("annotation_geometry.extract_page_density.avg_type_diversity_per_page", avg_type_diversity_per_page);
        features.push("annotation_geometry.extract_page_density.max_per_page", max_per_page);
        features.push("annotation_geometry.extract_page_density.max_type_diversity_per_page", max_type_diversity_per_page);
        features.push("annotation_geometry.extract_page_density.multi_type_page_count", multi_type_page_count_f64);
        features.push("annotation_geometry.extract_page_density.page_density_gini", page_density_gini);
        features.push("annotation_geometry.extract_page_density.pages_with_link_count", pages_with_link_count);
        features.push("annotation_geometry.extract_page_density.pages_with_widget_count", pages_with_widget_count);
        features.push("annotation_geometry.extract_page_density.std_per_page", std_per_page);
    }

    // ── extract_rect_stats ──
    {
        let mut areas: Vec<f64> = Vec::new();
        let mut aspect_ratios: Vec<f64> = Vec::new();
        let mut zero_area_count: usize = 0;
        let mut tiny_area_count: usize = 0;
        let mut off_page_count: usize = 0;
        let mut malformed_rect_count: usize = 0;

        for ann in annotations {
            let rect = match ann.rect {
                Some(r) => r,
                None => { malformed_rect_count += 1; continue; }
            };
            let (x0, y0, x1, y1) = (f32_to_f64(rect[0]), f32_to_f64(rect[1]), f32_to_f64(rect[2]), f32_to_f64(rect[3]));
            let w = x1 - x0;
            let h = y1 - y0;
            if w < 0.0 || h < 0.0 {
                off_page_count += 1;
                continue;
            }
            let area = w * h;
            areas.push(area);
            if area == 0.0 { zero_area_count += 1; }
            else if area < 1.0 { tiny_area_count += 1; }
            if w > 0.0 && h > 0.0 { aspect_ratios.push(w / h); }
            if x0 < 0.0 || y0 < 0.0 { off_page_count += 1; }
        }

        let max_area = if !areas.is_empty() {
            areas.iter().cloned().fold(f64::NEG_INFINITY, f64::max)
        } else {
            0.0
        };

        features.push("annotation_geometry.extract_rect_stats.area_gini_coeff",
            if !areas.is_empty() { gini(&areas) } else { 0.0 });
        features.push("annotation_geometry.extract_rect_stats.avg_area",
            if !areas.is_empty() { stats::avg_f64(&areas) } else { 0.0 });
        features.push("annotation_geometry.extract_rect_stats.avg_aspect_ratio",
            if !aspect_ratios.is_empty() { stats::avg_f64(&aspect_ratios) } else { 0.0 });
        features.push("annotation_geometry.extract_rect_stats.malformed_rect_count", malformed_rect_count as f64);
        features.push("annotation_geometry.extract_rect_stats.max_area", max_area);
        features.push("annotation_geometry.extract_rect_stats.max_area_log", (max_area + 1.0).log10());
        features.push("annotation_geometry.extract_rect_stats.min_area",
            if !areas.is_empty() { areas.iter().cloned().fold(f64::INFINITY, f64::min) } else { 0.0 });
        features.push("annotation_geometry.extract_rect_stats.off_page_count", off_page_count as f64);
        features.push("annotation_geometry.extract_rect_stats.std_area",
            if !areas.is_empty() { std_dev(&areas) } else { 0.0 });
        features.push("annotation_geometry.extract_rect_stats.std_aspect_ratio",
            if !aspect_ratios.is_empty() { std_dev(&aspect_ratios) } else { 0.0 });
        features.push("annotation_geometry.extract_rect_stats.tiny_area_count", tiny_area_count as f64);
        features.push("annotation_geometry.extract_rect_stats.zero_area_count", zero_area_count as f64);
    }

    features
}
