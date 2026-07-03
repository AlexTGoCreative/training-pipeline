//! Font descriptor deep analysis (category = "font_descriptor")
//!
//! Numeric metric stats, flag-bit distributions, and bounding-box geometry.

use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::stats;

// PDF font descriptor flag bits (bit positions, 1-based per spec)
const FLAG_FIXED_PITCH:  u32 = 1 << 0;
const FLAG_SERIF:        u32 = 1 << 1;
const FLAG_SYMBOLIC:     u32 = 1 << 2;
const FLAG_SCRIPT:       u32 = 1 << 3;
const FLAG_NONSYMBOLIC:  u32 = 1 << 5;
const FLAG_ITALIC:       u32 = 1 << 6;
const FLAG_ALLCAP:       u32 = 1 << 16;
const FLAG_SMALLCAP:     u32 = 1 << 17;
const FLAG_FORCEBOLD:    u32 = 1 << 18;

fn std_dev(values: &[f64]) -> f64 {
    if values.len() < 2 { return 0.0; }
    let avg = values.iter().sum::<f64>() / values.len() as f64;
    (values.iter().map(|v| (v - avg).powi(2)).sum::<f64>() / values.len() as f64).sqrt()
}

/// Convert f32 to f64 via serde_json's ryu serialisation, matching
/// Python's behaviour when deserialising JSON-serialised f32 values.
///
/// serde_json serialises f32 using Ryu (shortest round-trip decimal, e.g.
/// `2929.1992`). Python's JSON parser reads that string as float64, producing
/// a subtly different value than a direct f32→f64 bit-widening cast would
/// (which would give `2929.19921875`). Round-tripping through the same JSON
/// string keeps the Rust feature values in sync with the Python ground truth.
#[inline]
fn f32_to_f64(v: f32) -> f64 {
    let json = serde_json::to_string(&v).unwrap_or_default();
    json.parse::<f64>().unwrap_or(v as f64)
}

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(50);
    let fonts = pdf.fonts.as_deref().unwrap_or(&[]);

    // ── extract_descriptor_flags ──
    {
        let mut flags_values: Vec<f64> = Vec::new();
        let mut fixed_pitch_count: usize = 0;
        let mut serif_count: usize = 0;
        let mut symbolic_count: usize = 0;
        let mut script_count: usize = 0;
        let mut nonsymbolic_count: usize = 0;
        let mut italic_desc_count: usize = 0;
        let mut allcap_count: usize = 0;
        let mut smallcap_count: usize = 0;
        let mut forcebold_count: usize = 0;
        let mut flags_zero_count: usize = 0;
        let mut both_symbolic_nonsymbolic: usize = 0;

        for font in fonts {
            let fd = &font.font_descriptor;
            let flags = fd.flags.unwrap_or(0);
            flags_values.push(flags as f64);
            if flags == 0 { flags_zero_count += 1; }
            if flags & FLAG_FIXED_PITCH  != 0 { fixed_pitch_count += 1; }
            if flags & FLAG_SERIF        != 0 { serif_count += 1; }
            if flags & FLAG_SYMBOLIC     != 0 { symbolic_count += 1; }
            if flags & FLAG_SCRIPT       != 0 { script_count += 1; }
            if flags & FLAG_NONSYMBOLIC  != 0 { nonsymbolic_count += 1; }
            if flags & FLAG_ITALIC       != 0 { italic_desc_count += 1; }
            if flags & FLAG_ALLCAP       != 0 { allcap_count += 1; }
            if flags & FLAG_SMALLCAP     != 0 { smallcap_count += 1; }
            if flags & FLAG_FORCEBOLD    != 0 { forcebold_count += 1; }
            if (flags & FLAG_SYMBOLIC) != 0 && (flags & FLAG_NONSYMBOLIC) != 0 {
                both_symbolic_nonsymbolic += 1;
            }
        }

        features.push("font_descriptor.extract_descriptor_flags.both_symbolic_nonsymbolic_count",
            both_symbolic_nonsymbolic as f64);
        if !flags_values.is_empty() {
            features.push("font_descriptor.extract_descriptor_flags.flags_avg", stats::avg_f64(&flags_values));
            features.push("font_descriptor.extract_descriptor_flags.flags_max",
                flags_values.iter().cloned().fold(0.0_f64, f64::max));
            features.push("font_descriptor.extract_descriptor_flags.flags_std", std_dev(&flags_values));
        } else {
            features.push("font_descriptor.extract_descriptor_flags.flags_avg", 0.0);
            features.push("font_descriptor.extract_descriptor_flags.flags_max", 0.0);
            features.push("font_descriptor.extract_descriptor_flags.flags_std", 0.0);
        }
        features.push("font_descriptor.extract_descriptor_flags.flags_zero_count",        flags_zero_count as f64);
        features.push("font_descriptor.extract_descriptor_flags.has_allcap_count",        allcap_count as f64);
        features.push("font_descriptor.extract_descriptor_flags.has_fixed_pitch_count",   fixed_pitch_count as f64);
        features.push("font_descriptor.extract_descriptor_flags.has_forcebold_count",     forcebold_count as f64);
        features.push("font_descriptor.extract_descriptor_flags.has_italic_desc_count",   italic_desc_count as f64);
        features.push("font_descriptor.extract_descriptor_flags.has_nonsymbolic_count",   nonsymbolic_count as f64);
        features.push("font_descriptor.extract_descriptor_flags.has_script_count",        script_count as f64);
        features.push("font_descriptor.extract_descriptor_flags.has_serif_count",         serif_count as f64);
        features.push("font_descriptor.extract_descriptor_flags.has_smallcap_count",      smallcap_count as f64);
        features.push("font_descriptor.extract_descriptor_flags.has_symbolic_count",      symbolic_count as f64);
    }

    // ── extract_descriptor_metrics ──
    {
        let mut weights: Vec<f64> = Vec::new();
        let mut italic_angles: Vec<f64> = Vec::new();
        let mut ascents: Vec<f64> = Vec::new();
        let mut descents: Vec<f64> = Vec::new();
        let mut cap_heights: Vec<f64> = Vec::new();
        let mut stem_vs: Vec<f64> = Vec::new();
        let mut descriptor_count: usize = 0;
        let mut zero_stemv_count: usize = 0;
        let mut negative_descent_count: usize = 0;
        let mut italic_count: usize = 0;

        for font in fonts {
            let fd = &font.font_descriptor;
            descriptor_count += 1;

            let weight = f32_to_f64(fd.font_weight.unwrap_or(0.0));
            weights.push(weight);
            let italic_angle = f32_to_f64(fd.italic_angle.unwrap_or(0.0));
            italic_angles.push(italic_angle);
            if italic_angle != 0.0 { italic_count += 1; }
            let ascent = f32_to_f64(fd.ascent.unwrap_or(0.0));
            ascents.push(ascent);
            let descent = f32_to_f64(fd.descent.unwrap_or(0.0));
            descents.push(descent);
            if descent < 0.0 { negative_descent_count += 1; }
            let cap_height = f32_to_f64(fd.cap_height.unwrap_or(0.0));
            cap_heights.push(cap_height);
            let stem_v = f32_to_f64(fd.stem_v.unwrap_or(0.0));
            stem_vs.push(stem_v);
            if stem_v == 0.0 { zero_stemv_count += 1; }
        }

        let metrics_data = [
            ("ascent", &ascents),
            ("cap_height", &cap_heights),
            ("descent", &descents),
            ("italic_angle", &italic_angles),
            ("stem_v", &stem_vs),
            ("weight", &weights),
        ];

        // Push avg_* features
        for (name, values) in &metrics_data {
            if !values.is_empty() {
                features.push_owned(format!("font_descriptor.extract_descriptor_metrics.avg_{}", name),
                    stats::avg_f64(values));
            } else {
                features.push_owned(format!("font_descriptor.extract_descriptor_metrics.avg_{}", name), 0.0);
            }
        }

        features.push("font_descriptor.extract_descriptor_metrics.descriptor_count", descriptor_count as f64);
        features.push("font_descriptor.extract_descriptor_metrics.italic_count", italic_count as f64);

        // Push max_* features
        for (name, values) in &metrics_data {
            if !values.is_empty() {
                features.push_owned(format!("font_descriptor.extract_descriptor_metrics.max_{}", name),
                    values.iter().cloned().fold(f64::NEG_INFINITY, f64::max));
            } else {
                features.push_owned(format!("font_descriptor.extract_descriptor_metrics.max_{}", name), 0.0);
            }
        }

        // Push min_* features
        for (name, values) in &metrics_data {
            if !values.is_empty() {
                features.push_owned(format!("font_descriptor.extract_descriptor_metrics.min_{}", name),
                    values.iter().cloned().fold(f64::INFINITY, f64::min));
            } else {
                features.push_owned(format!("font_descriptor.extract_descriptor_metrics.min_{}", name), 0.0);
            }
        }

        features.push("font_descriptor.extract_descriptor_metrics.negative_descent_count", negative_descent_count as f64);

        // Push std_* features
        for (name, values) in &metrics_data {
            if !values.is_empty() {
                features.push_owned(format!("font_descriptor.extract_descriptor_metrics.std_{}", name),
                    std_dev(values));
            } else {
                features.push_owned(format!("font_descriptor.extract_descriptor_metrics.std_{}", name), 0.0);
            }
        }

        features.push("font_descriptor.extract_descriptor_metrics.zero_stemv_count", zero_stemv_count as f64);
    }

    // ── extract_fontbbox_stats ──
    {
        let mut bbox_widths: Vec<f64> = Vec::new();
        let mut bbox_heights: Vec<f64> = Vec::new();
        let mut bbox_areas: Vec<f64> = Vec::new();
        let mut negative_bbox_count: usize = 0;
        let mut zero_bbox_count: usize = 0;

        for font in fonts {
            let fd = &font.font_descriptor;
            let bb = match fd.font_bbox.as_deref() {
                Some(b) if b.len() == 4 => b,
                _ => continue,
            };
            let (llx, lly, urx, ury) = (f32_to_f64(bb[0]), f32_to_f64(bb[1]), f32_to_f64(bb[2]), f32_to_f64(bb[3]));
            let w = urx - llx;
            let h = ury - lly;
            if w <= 0.0 || h <= 0.0 {
                if w == 0.0 && h == 0.0 { zero_bbox_count += 1; }
                else { negative_bbox_count += 1; }
                continue;
            }
            bbox_widths.push(w);
            bbox_heights.push(h);
            bbox_areas.push(w * h);
        }

        if !bbox_widths.is_empty() {
            features.push("font_descriptor.extract_fontbbox_stats.avg_bbox_height",  stats::avg_f64(&bbox_heights));
            features.push("font_descriptor.extract_fontbbox_stats.avg_bbox_width",   stats::avg_f64(&bbox_widths));
            features.push("font_descriptor.extract_fontbbox_stats.bbox_area_std",    std_dev(&bbox_areas));
            features.push("font_descriptor.extract_fontbbox_stats.max_bbox_height",
                bbox_heights.iter().cloned().fold(0.0_f64, f64::max));
            features.push("font_descriptor.extract_fontbbox_stats.max_bbox_width",
                bbox_widths.iter().cloned().fold(0.0_f64, f64::max));
            features.push("font_descriptor.extract_fontbbox_stats.negative_bbox_count", negative_bbox_count as f64);
            features.push("font_descriptor.extract_fontbbox_stats.std_bbox_height",  std_dev(&bbox_heights));
            features.push("font_descriptor.extract_fontbbox_stats.std_bbox_width",   std_dev(&bbox_widths));
            features.push("font_descriptor.extract_fontbbox_stats.zero_bbox_count", zero_bbox_count as f64);
        } else {
            features.push("font_descriptor.extract_fontbbox_stats.avg_bbox_height", 0.0);
            features.push("font_descriptor.extract_fontbbox_stats.avg_bbox_width", 0.0);
            features.push("font_descriptor.extract_fontbbox_stats.bbox_area_std", 0.0);
            features.push("font_descriptor.extract_fontbbox_stats.max_bbox_height", 0.0);
            features.push("font_descriptor.extract_fontbbox_stats.max_bbox_width", 0.0);
            features.push("font_descriptor.extract_fontbbox_stats.negative_bbox_count", negative_bbox_count as f64);
            features.push("font_descriptor.extract_fontbbox_stats.std_bbox_height", 0.0);
            features.push("font_descriptor.extract_fontbbox_stats.std_bbox_width", 0.0);
            features.push("font_descriptor.extract_fontbbox_stats.zero_bbox_count", zero_bbox_count as f64);
        }
    }

    features
}
