//! Percentile spread and per-page resource-key distribution (category = "page_resource_stats")
//!
//! `engineering::pdf::page_geometry` and `engineering::pdf::page_resources`
//! already cover avg/min/max/std for mediabox dimensions and per-resource-type
//! (font/xobject/extgstate/pattern) name diversity. This module adds the
//! percentile spread (p25/p75/IQR) of page dimensions and aspect ratio, plus
//! the combined per-page resource-key-count distribution (total resource
//! names referenced by a page, across all four resource kinds together),
//! which neither sibling module computes.

use crate::extractor::FeatureVector;
use crate::engineering::pdf::utils::rect_f32_to_f64;
use argus_parser::PDFData;
use argus_parser::toolkit::stats;

fn std_dev(values: &[f64]) -> f64 {
    if values.len() < 2 { return 0.0; }
    let avg = values.iter().sum::<f64>() / values.len() as f64;
    (values.iter().map(|v| (v - avg).powi(2)).sum::<f64>() / values.len() as f64).sqrt()
}

/// Linear-interpolation percentile (`p` in `[0.0, 1.0]`) over an already-sorted slice.
fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() { return 0.0; }
    if sorted.len() == 1 { return sorted[0]; }
    let idx = p * (sorted.len() - 1) as f64;
    let lo = idx.floor() as usize;
    let hi = idx.ceil() as usize;
    if lo == hi {
        sorted[lo]
    } else {
        let frac = idx - lo as f64;
        sorted[lo] + (sorted[hi] - sorted[lo]) * frac
    }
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

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(16);
    let page_details = pdf.structure.pages.page_details.as_deref().unwrap_or(&[]);

    // ── page dimension / aspect-ratio percentile spread ──
    {
        let mut widths: Vec<f64> = Vec::new();
        let mut heights: Vec<f64> = Vec::new();
        let mut aspect_ratios: Vec<f64> = Vec::new();

        for page in page_details {
            let (w, h) = match page.media_box {
                Some(mb) => {
                    let mb = rect_f32_to_f64(mb);
                    (mb[2] - mb[0], mb[3] - mb[1])
                }
                None => (0.0, 0.0),
            };
            widths.push(w);
            heights.push(h);
            if w > 0.0 && h > 0.0 {
                aspect_ratios.push(w / h);
            }
        }

        widths.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        heights.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        aspect_ratios.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

        features.push("page_resource_stats.aspect_ratio_iqr",
            percentile(&aspect_ratios, 0.75) - percentile(&aspect_ratios, 0.25));
        features.push("page_resource_stats.aspect_ratio_p25", percentile(&aspect_ratios, 0.25));
        features.push("page_resource_stats.aspect_ratio_p75", percentile(&aspect_ratios, 0.75));
        features.push("page_resource_stats.height_iqr",
            percentile(&heights, 0.75) - percentile(&heights, 0.25));
        features.push("page_resource_stats.height_p25", percentile(&heights, 0.25));
        features.push("page_resource_stats.height_p75", percentile(&heights, 0.75));
        features.push("page_resource_stats.width_iqr",
            percentile(&widths, 0.75) - percentile(&widths, 0.25));
        features.push("page_resource_stats.width_p25", percentile(&widths, 0.25));
        features.push("page_resource_stats.width_p75", percentile(&widths, 0.75));
    }

    // ── combined per-page resource-key-count distribution ──
    {
        let mut totals: Vec<f64> = Vec::new();

        for page in page_details {
            let res = &page.resources;
            let n = res.fonts.as_deref().map_or(0, |v| v.len())
                + res.xobjects.as_deref().map_or(0, |v| v.len())
                + res.ext_gstate.as_deref().map_or(0, |v| v.len())
                + res.patterns.as_deref().map_or(0, |v| v.len());
            totals.push(n as f64);
        }

        let mut sorted_totals = totals.clone();
        sorted_totals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

        let no_resource_count = totals.iter().filter(|&&v| v == 0.0).count() as f64;
        let page_count = totals.len() as f64;

        features.push("page_resource_stats.pages_with_no_resources_ratio",
            if page_count > 0.0 { no_resource_count / page_count } else { 0.0 });
        features.push("page_resource_stats.total_resource_key_avg",
            if totals.is_empty() { 0.0 } else { stats::avg_f64(&totals) });
        features.push("page_resource_stats.total_resource_key_gini", gini(&totals));
        features.push("page_resource_stats.total_resource_key_max",
            totals.iter().cloned().fold(0.0_f64, f64::max));
        features.push("page_resource_stats.total_resource_key_p25", percentile(&sorted_totals, 0.25));
        features.push("page_resource_stats.total_resource_key_p75", percentile(&sorted_totals, 0.75));
        features.push("page_resource_stats.total_resource_key_std", std_dev(&totals));
    }

    features
}
