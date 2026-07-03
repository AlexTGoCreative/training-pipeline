//! Deep image analysis (category = "image_deep")
//!
//! Pixel-level geometry, Decode array consistency, soft-mask sharing,
//! and filter complexity.

use std::collections::{HashMap, HashSet};
use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::{math, stats};

const STANDARD_FILTERS: &[&str] = &[
    "flatedecode", "dctdecode", "jpxdecode", "ccittfaxdecode",
    "jbig2decode", "lzwdecode", "asciihexdecode", "ascii85decode",
    "runlengthdecode", "crypt",
];

fn std_dev(values: &[f64]) -> f64 {
    if values.len() < 2 { return 0.0; }
    let avg = values.iter().sum::<f64>() / values.len() as f64;
    (values.iter().map(|v| (v - avg).powi(2)).sum::<f64>() / values.len() as f64).sqrt()
}

fn is_chained_filter(filter_str: &str) -> bool {
    let stripped = filter_str.trim();
    if stripped.contains(' ') {
        // more than 1 non-empty word → chained
        stripped.split_whitespace().filter(|t| !t.is_empty()).count() > 1
    } else {
        stripped.contains('/') || stripped.contains(',') || stripped.contains(';')
    }
}

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(38);
    let images = pdf.images.as_deref().unwrap_or(&[]);

    // ── extract_decode_stats ──
    {
        let mut has_decode_count: usize = 0;
        let mut non_standard_decode_count: usize = 0;
        let mut range_spreads: Vec<f64> = Vec::new();

        for img in images {
            let decode = match img.decode.as_deref() {
                Some(d) if !d.is_empty() => d,
                _ => continue,
            };
            has_decode_count += 1;
            let floats: Vec<f64> = decode.iter().map(|&v| v as f64).collect();
            let mut non_standard = false;
            let mut i = 0;
            while i + 1 < floats.len() {
                let (lo, hi) = (floats[i], floats[i + 1]);
                if lo != 0.0 || hi != 1.0 { non_standard = true; }
                range_spreads.push((hi - lo).abs());
                i += 2;
            }
            if non_standard { non_standard_decode_count += 1; }
        }

        features.push("image_deep.extract_decode_stats.decode_range_spread_avg",
            if range_spreads.is_empty() { 0.0 } else { stats::avg_f64(&range_spreads) });
        features.push("image_deep.extract_decode_stats.decode_range_spread_max",
            range_spreads.iter().cloned().fold(0.0_f64, f64::max));
        features.push("image_deep.extract_decode_stats.decode_range_spread_std",
            if range_spreads.len() < 2 { 0.0 } else { std_dev(&range_spreads) });
        features.push("image_deep.extract_decode_stats.has_decode_count", has_decode_count as f64);
        features.push("image_deep.extract_decode_stats.non_standard_decode_count", non_standard_decode_count as f64);
    }

    // ── extract_filter_depth ──
    {
        let mut chained_filter_count: usize = 0;
        let mut unusual_filter_count: usize = 0;
        let mut raw_no_filter_count: usize = 0;
        let mut crypt_filter_count: usize = 0;

        for img in images {
            let filter_val = match img.filter {
                Some(f) => f.to_lowercase(),
                None => { raw_no_filter_count += 1; continue; }
            };
            if filter_val.is_empty() { raw_no_filter_count += 1; continue; }

            if is_chained_filter(&filter_val) { chained_filter_count += 1; }

            // re-tokenise from the lowercase string
            for token in filter_val.replace(',', " ").replace(';', " ").split_whitespace() {
                let t = token.trim_start_matches('/');
                if t == "crypt" { crypt_filter_count += 1; }
                if !t.is_empty() && !STANDARD_FILTERS.contains(&t) { unusual_filter_count += 1; }
            }
        }

        let total = images.len();
        features.push("image_deep.extract_filter_depth.chained_filter_count", chained_filter_count as f64);
        features.push("image_deep.extract_filter_depth.chained_filter_ratio",
            if total > 0 { chained_filter_count as f64 / total as f64 } else { 0.0 });
        features.push("image_deep.extract_filter_depth.crypt_filter_count", crypt_filter_count as f64);
        features.push("image_deep.extract_filter_depth.filter_absent_ratio",
            if total > 0 { raw_no_filter_count as f64 / total as f64 } else { 0.0 });
        features.push("image_deep.extract_filter_depth.raw_no_filter_count", raw_no_filter_count as f64);
        features.push("image_deep.extract_filter_depth.unusual_filter_count", unusual_filter_count as f64);
    }

    // ── extract_pixel_stats ──
    {
        let mut pixel_counts: Vec<f64> = Vec::new();
        let mut aspect_ratios: Vec<f64> = Vec::new();
        let mut tracker_count: usize = 0;
        let mut very_small_count: usize = 0;
        let mut very_large_count: usize = 0;
        let mut square_count: usize = 0;

        for img in images {
            let w = img.width.unwrap_or(0) as f64;
            let h = img.height.unwrap_or(0) as f64;
            let pixels = w * h;
            pixel_counts.push(pixels);
            if w == 1.0 && h == 1.0 { tracker_count += 1; }
            if pixels > 0.0 && pixels < 100.0 { very_small_count += 1; }
            if pixels > 10_000_000.0 { very_large_count += 1; }
            if w == h && w > 0.0 { square_count += 1; }
            if w > 0.0 && h > 0.0 { aspect_ratios.push(w / h); }
        }

        // Compute values first, push alphabetically at the end
        let max_pix = if !pixel_counts.is_empty() {
            pixel_counts.iter().cloned().fold(0.0_f64, f64::max)
        } else {
            0.0
        };
        let avg_pixels = if !pixel_counts.is_empty() { stats::avg_f64(&pixel_counts) } else { 0.0 };
        let std_pixels = if !pixel_counts.is_empty() { std_dev(&pixel_counts) } else { 0.0 };
        let min_pixels = if !pixel_counts.is_empty() {
            pixel_counts.iter().cloned().fold(f64::INFINITY, f64::min)
        } else {
            0.0
        };
        let max_pixels = max_pix;
        let max_pixels_log = if !pixel_counts.is_empty() { math::log_f64(max_pix + 1.0, 10.0) } else { 0.0 };

        let avg_aspect_ratio = if !aspect_ratios.is_empty() { stats::avg_f64(&aspect_ratios) } else { 0.0 };
        let std_aspect_ratio = if !aspect_ratios.is_empty() { std_dev(&aspect_ratios) } else { 0.0 };
        let min_aspect_ratio = if !aspect_ratios.is_empty() {
            aspect_ratios.iter().cloned().fold(f64::INFINITY, f64::min)
        } else {
            0.0
        };
        let max_aspect_ratio = if !aspect_ratios.is_empty() {
            aspect_ratios.iter().cloned().fold(f64::NEG_INFINITY, f64::max)
        } else {
            0.0
        };

        // Push in alphabetical order
        features.push("image_deep.extract_pixel_stats.avg_aspect_ratio", avg_aspect_ratio);
        features.push("image_deep.extract_pixel_stats.avg_pixels", avg_pixels);
        features.push("image_deep.extract_pixel_stats.max_aspect_ratio", max_aspect_ratio);
        features.push("image_deep.extract_pixel_stats.max_pixels", max_pixels);
        features.push("image_deep.extract_pixel_stats.max_pixels_log", max_pixels_log);
        features.push("image_deep.extract_pixel_stats.min_aspect_ratio", min_aspect_ratio);
        features.push("image_deep.extract_pixel_stats.min_pixels", min_pixels);
        features.push("image_deep.extract_pixel_stats.square_count", square_count as f64);
        features.push("image_deep.extract_pixel_stats.std_aspect_ratio", std_aspect_ratio);
        features.push("image_deep.extract_pixel_stats.std_pixels", std_pixels);
        features.push("image_deep.extract_pixel_stats.tracker_count", tracker_count as f64);
        features.push("image_deep.extract_pixel_stats.very_large_count", very_large_count as f64);
        features.push("image_deep.extract_pixel_stats.very_small_count", very_small_count as f64);
    }

    // ── extract_smask_stats ──
    {
        let mut smask_ids: Vec<u32> = Vec::new();
        let mut smask_id_set: HashSet<u32> = HashSet::new();
        let mut mask_flag_count: usize = 0;
        let mut mask_and_smask_count: usize = 0;

        for img in images {
            let has_smask = img.smask.map(|s| s != 0).unwrap_or(false);
            let has_mask = img.mask == Some(true);
            if has_smask {
                let sid = img.smask.unwrap();
                smask_ids.push(sid);
                smask_id_set.insert(sid);
            }
            if has_mask { mask_flag_count += 1; }
            if has_smask && has_mask { mask_and_smask_count += 1; }
        }

        // Count smask IDs referenced by more than one image
        let mut smask_counter: HashMap<u32, usize> = HashMap::new();
        for &id in &smask_ids { *smask_counter.entry(id).or_insert(0) += 1; }
        let shared_smask_count = smask_counter.values().filter(|&&c| c > 1).count();

        features.push("image_deep.extract_smask_stats.has_smask_count", smask_ids.len() as f64);
        features.push("image_deep.extract_smask_stats.mask_and_smask_count", mask_and_smask_count as f64);
        features.push("image_deep.extract_smask_stats.mask_flag_count", mask_flag_count as f64);
        features.push("image_deep.extract_smask_stats.shared_smask_count", shared_smask_count as f64);
        features.push("image_deep.extract_smask_stats.smask_ratio",
            if !images.is_empty() { smask_ids.len() as f64 / images.len() as f64 } else { 0.0 });
        features.push("image_deep.extract_smask_stats.unique_smask_count", smask_id_set.len() as f64);
    }

    features
}
