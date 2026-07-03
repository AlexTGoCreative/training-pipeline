//! Per-page geometry and resource distribution (category = "page_geometry")

use crate::extractor::FeatureVector;
use crate::engineering::pdf::utils::rect_f32_to_f64;
use argus_parser::PDFData;
use argus_parser::toolkit::stats;

// Standard page sizes in points (width, height)
const STANDARD_SIZES: &[(f64, f64)] = &[
    (595.0, 842.0), (842.0, 595.0),   // A4 portrait / landscape
    (612.0, 792.0), (792.0, 612.0),   // Letter portrait / landscape
    (612.0, 1008.0), (1008.0, 612.0), // Legal portrait / landscape
];
const STD_TOLERANCE: f64 = 5.0;

fn is_standard_size(w: f64, h: f64) -> bool {
    STANDARD_SIZES.iter().any(|&(sw, sh)| (w - sw).abs() <= STD_TOLERANCE && (h - sh).abs() <= STD_TOLERANCE)
}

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

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(44);
    let page_details = pdf.structure.pages.page_details.as_deref().unwrap_or(&[]);

    // ── extract_cropbox_stats ──
    {
        let mut has_cropbox_count: usize = 0;
        let mut cropbox_differs_count: usize = 0;
        let mut area_ratios: Vec<f64> = Vec::new();

        for page in page_details {
            let cb = match page.crop_box { Some(c) => rect_f32_to_f64(c), None => continue };
            has_cropbox_count += 1;
            if let Some(mb) = page.media_box {
                let mb = rect_f32_to_f64(mb);
                let mb_w = mb[2] - mb[0];
                let mb_h = mb[3] - mb[1];
                let cb_w = cb[2] - cb[0];
                let cb_h = cb[3] - cb[1];
                let mb_area = mb_w * mb_h;
                if mb_area > 0.0 {
                    let ratio = (cb_w * cb_h) / mb_area;
                    area_ratios.push(ratio);
                    if (ratio - 1.0).abs() > 0.01 { cropbox_differs_count += 1; }
                }
            }
        }

        // Alphabetical order
        features.push("page_geometry.extract_cropbox_stats.avg_cropbox_area_ratio",
            if area_ratios.is_empty() { 0.0 } else { stats::avg_f64(&area_ratios) });
        features.push("page_geometry.extract_cropbox_stats.cropbox_differs_count", cropbox_differs_count as f64);
        features.push("page_geometry.extract_cropbox_stats.has_cropbox_count", has_cropbox_count as f64);
        features.push("page_geometry.extract_cropbox_stats.min_cropbox_area_ratio",
            if area_ratios.is_empty() { 0.0 } else { area_ratios.iter().cloned().fold(f64::INFINITY, f64::min) });
        features.push("page_geometry.extract_cropbox_stats.std_cropbox_area_ratio",
            if area_ratios.is_empty() { 0.0 } else { std_dev(&area_ratios) });
    }

    // ── extract_mediabox_stats ──
    {
        let mut widths: Vec<f64> = Vec::new();
        let mut heights: Vec<f64> = Vec::new();
        let mut aspect_ratios: Vec<f64> = Vec::new();
        let mut zero_area_count: usize = 0;
        let mut non_standard_count: usize = 0;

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

            if w <= 0.0 || h <= 0.0 {
                zero_area_count += 1;
            } else {
                aspect_ratios.push(w / h);
                if !is_standard_size(w, h) { non_standard_count += 1; }
            }
        }

        // Alphabetical order
        if !aspect_ratios.is_empty() {
            features.push("page_geometry.extract_mediabox_stats.aspect_ratio_avg", stats::avg_f64(&aspect_ratios));
            features.push("page_geometry.extract_mediabox_stats.aspect_ratio_max",
                aspect_ratios.iter().cloned().fold(f64::NEG_INFINITY, f64::max));
            features.push("page_geometry.extract_mediabox_stats.aspect_ratio_min",
                aspect_ratios.iter().cloned().fold(f64::INFINITY, f64::min));
            features.push("page_geometry.extract_mediabox_stats.aspect_ratio_std", std_dev(&aspect_ratios));
        } else {
            features.push("page_geometry.extract_mediabox_stats.aspect_ratio_avg", 0.0);
            features.push("page_geometry.extract_mediabox_stats.aspect_ratio_max", 0.0);
            features.push("page_geometry.extract_mediabox_stats.aspect_ratio_min", 0.0);
            features.push("page_geometry.extract_mediabox_stats.aspect_ratio_std", 0.0);
        }
        if !widths.is_empty() {
            let avg_w = stats::avg_f64(&widths);
            let avg_h = stats::avg_f64(&heights);
            let tol_w = if avg_w > 0.0 { avg_w * 0.01 } else { 1.0 };
            let tol_h = if avg_h > 0.0 { avg_h * 0.01 } else { 1.0 };
            features.push("page_geometry.extract_mediabox_stats.avg_height", avg_h);
            features.push("page_geometry.extract_mediabox_stats.avg_width", avg_w);
            features.push("page_geometry.extract_mediabox_stats.consistent_height_ratio",
                heights.iter().filter(|&&v| (v - avg_h).abs() <= tol_h).count() as f64 / heights.len() as f64);
            features.push("page_geometry.extract_mediabox_stats.consistent_width_ratio",
                widths.iter().filter(|&&v| (v - avg_w).abs() <= tol_w).count() as f64 / widths.len() as f64);
            features.push("page_geometry.extract_mediabox_stats.max_height", heights.iter().cloned().fold(0.0_f64, f64::max));
            features.push("page_geometry.extract_mediabox_stats.max_width",  widths.iter().cloned().fold(0.0_f64, f64::max));
            features.push("page_geometry.extract_mediabox_stats.min_height", heights.iter().cloned().fold(f64::INFINITY, f64::min));
            features.push("page_geometry.extract_mediabox_stats.min_width",  widths.iter().cloned().fold(f64::INFINITY, f64::min));
            features.push("page_geometry.extract_mediabox_stats.non_standard_size_count", non_standard_count as f64);
            features.push("page_geometry.extract_mediabox_stats.std_height", std_dev(&heights));
            features.push("page_geometry.extract_mediabox_stats.std_width",  std_dev(&widths));
        } else {
            for k in &["avg_height","avg_width","consistent_height_ratio","consistent_width_ratio",
                       "max_height","max_width","min_height","min_width","non_standard_size_count","std_height","std_width"] {
                features.push_owned(format!("page_geometry.extract_mediabox_stats.{}", k), 0.0);
            }
        }
        features.push("page_geometry.extract_mediabox_stats.zero_area_page_count", zero_area_count as f64);
    }

    // ── extract_resource_distribution ──
    {
        let mut font_counts: Vec<f64> = Vec::new();
        let mut xobj_counts: Vec<f64> = Vec::new();
        let mut extgstate_counts: Vec<f64> = Vec::new();
        let mut pattern_counts: Vec<f64> = Vec::new();
        let mut blank_page_count: usize = 0;

        for page in page_details {
            let res = &page.resources;
            let fc = res.fonts.as_deref().map_or(0, |f| f.len());
            let xc = res.xobjects.as_deref().map_or(0, |x| x.len());
            let gc = res.ext_gstate.as_deref().map_or(0, |g| g.len());
            let pc = res.patterns.as_deref().map_or(0, |p| p.len());
            font_counts.push(fc as f64);
            xobj_counts.push(xc as f64);
            extgstate_counts.push(gc as f64);
            pattern_counts.push(pc as f64);
            if fc == 0 && xc == 0 { blank_page_count += 1; }
        }

        // Alphabetical order
        features.push("page_geometry.extract_resource_distribution.avg_font_res",
            if font_counts.is_empty() { 0.0 } else { stats::avg_f64(&font_counts) });
        features.push("page_geometry.extract_resource_distribution.avg_xobj_res",
            if xobj_counts.is_empty() { 0.0 } else { stats::avg_f64(&xobj_counts) });
        features.push("page_geometry.extract_resource_distribution.blank_page_count", blank_page_count as f64);
        features.push("page_geometry.extract_resource_distribution.extgstate_total", extgstate_counts.iter().sum::<f64>());
        features.push("page_geometry.extract_resource_distribution.font_res_gini",   gini(&font_counts));
        features.push("page_geometry.extract_resource_distribution.font_res_std",    std_dev(&font_counts));
        features.push("page_geometry.extract_resource_distribution.max_font_res",
            font_counts.iter().cloned().fold(0.0_f64, f64::max));
        features.push("page_geometry.extract_resource_distribution.max_xobj_res",
            xobj_counts.iter().cloned().fold(0.0_f64, f64::max));
        features.push("page_geometry.extract_resource_distribution.pages_with_patterns_count",
            pattern_counts.iter().filter(|&&v| v > 0.0).count() as f64);
        features.push("page_geometry.extract_resource_distribution.patterns_total",  pattern_counts.iter().sum::<f64>());
        features.push("page_geometry.extract_resource_distribution.xobj_res_gini",   gini(&xobj_counts));
        features.push("page_geometry.extract_resource_distribution.xobj_res_std",    std_dev(&xobj_counts));
    }

    // ── extract_rotation_stats ──
    {
        let rotations: Vec<i32> = page_details.iter()
            .map(|p| p.rotate.unwrap_or(0) % 360)
            .collect();
        let has_rotation_count = rotations.iter().filter(|&&r| r != 0).count();
        let unique_rots: std::collections::HashSet<i32> = rotations.iter().copied().collect();

        // Alphabetical order
        features.push("page_geometry.extract_rotation_stats.all_same_rotation",
            if unique_rots.len() <= 1 { 1.0 } else { 0.0 });
        features.push("page_geometry.extract_rotation_stats.has_rotation_count", has_rotation_count as f64);
        features.push("page_geometry.extract_rotation_stats.rotation_180_count", rotations.iter().filter(|&&r| r == 180).count() as f64);
        features.push("page_geometry.extract_rotation_stats.rotation_270_count", rotations.iter().filter(|&&r| r == 270).count() as f64);
        features.push("page_geometry.extract_rotation_stats.rotation_90_count",  rotations.iter().filter(|&&r| r == 90).count() as f64);
        features.push("page_geometry.extract_rotation_stats.rotation_unique_count", unique_rots.len() as f64);
    }

    features
}
