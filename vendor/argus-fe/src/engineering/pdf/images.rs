//! Image feature extraction (category = "images")

use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::{encoding, math, stats};

const NUM_MURMURHASH_BINS: u32 = 16;

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(32);
    let images = pdf.images.as_deref().unwrap_or(&[]);

    // ── image_format_info ──
    {
        let color_spaces: Vec<String> = images.iter()
            .filter_map(|img| img.color_space)
            .map(|cs| cs.trim().to_lowercase())
            .collect();
        let filters: Vec<String> = images.iter()
            .filter_map(|img| img.filter)
            .map(|f| f.trim().to_lowercase())
            .collect();
        let bpc_list: Vec<f64> = images.iter()
            .filter_map(|img| img.bits_per_component)
            .map(|b| b as f64)
            .collect();

        let unique_cs: std::collections::HashSet<&str> = color_spaces.iter().map(String::as_str).collect();
        let unique_filt: std::collections::HashSet<&str> = filters.iter().map(String::as_str).collect();

        let avg_bpc = if bpc_list.is_empty() { 0.0 } else { stats::avg_f64(&bpc_list) };
        let max_bpc = bpc_list.iter().cloned().fold(0.0_f64, f64::max);
        let has_dctdecode = if unique_filt.contains("dctdecode") { 1.0 } else { 0.0 };
        let has_jpxdecode = if unique_filt.contains("jpxdecode") { 1.0 } else { 0.0 };
        let has_jbig2decode = if unique_filt.contains("jbig2decode") { 1.0 } else { 0.0 };
        let has_ccittfaxdecode = if unique_filt.contains("ccittfaxdecode") { 1.0 } else { 0.0 };
       let has_flatedecode = if unique_filt.contains("flatedecode") { 1.0 } else { 0.0 };

        let (filter_bins_mode, filter_bins_avg, filter_bins_max) = if !filters.is_empty() {
            let bins: Vec<i64> = filters.iter()
                .map(|f| encoding::murmurhash_str(f, NUM_MURMURHASH_BINS) as i64)
                .collect();
            (
                stats::mode(&bins).unwrap_or(0) as f64,
                stats::avg_i64(&bins),
                *bins.iter().max().unwrap() as f64
            )
        } else {
            (0.0, 0.0, 0.0)
        };

        let (cs_bins_mode, cs_bins_avg, cs_bins_max) = if !color_spaces.is_empty() {
            let cs_bins: Vec<i64> = color_spaces.iter()
                .map(|cs| encoding::murmurhash_str(cs, NUM_MURMURHASH_BINS) as i64)
                .collect();
            (
                stats::mode(&cs_bins).unwrap_or(0) as f64,
                stats::avg_i64(&cs_bins),
                *cs_bins.iter().max().unwrap() as f64
            )
        } else {
            (0.0, 0.0, 0.0)
        };

        features.push("images.image_format_info.avg_bits_per_component", avg_bpc);
        features.push("images.image_format_info.color_space_bins_avg", cs_bins_avg);
        features.push("images.image_format_info.color_space_bins_max", cs_bins_max);
        features.push("images.image_format_info.color_space_bins_mode", cs_bins_mode);
        features.push("images.image_format_info.filter_bins_avg", filter_bins_avg);
        features.push("images.image_format_info.filter_bins_max", filter_bins_max);
        features.push("images.image_format_info.filter_bins_mode", filter_bins_mode);
        features.push("images.image_format_info.has_ccittfaxdecode", has_ccittfaxdecode);
        features.push("images.image_format_info.has_dctdecode", has_dctdecode);
        features.push("images.image_format_info.has_flatedecode", has_flatedecode);
        features.push("images.image_format_info.has_jbig2decode", has_jbig2decode);
        features.push("images.image_format_info.has_jpxdecode", has_jpxdecode);
        features.push("images.image_format_info.max_bits_per_component", max_bpc);
        features.push("images.image_format_info.unique_color_space_count", unique_cs.len() as f64);
        features.push("images.image_format_info.unique_filter_count", unique_filt.len() as f64);
    }

    // ── image_table_info ──
    {
        let total_count = images.len() as f64;
        let mut widths: Vec<f64> = Vec::new();
        let mut heights: Vec<f64> = Vec::new();
        let mut sizes: Vec<f64> = Vec::new();

        for img in images {
            if let Some(w) = img.width  { widths.push(w as f64); }
            if let Some(h) = img.height { heights.push(h as f64); }
            if let Some(s) = img.size   { sizes.push(s as f64); }
        }

        let total_size: f64 = sizes.iter().sum();
        let max_size = sizes.iter().cloned().fold(0.0_f64, f64::max);
        let avg_size = if sizes.is_empty() { 0.0 } else { stats::avg_f64(&sizes) };
        let avg_width = if widths.is_empty() { 0.0 } else { stats::avg_f64(&widths) };
        let avg_height = if heights.is_empty() { 0.0 } else { stats::avg_f64(&heights) };
        let max_width = widths.iter().cloned().fold(0.0_f64, f64::max);
        let max_height = heights.iter().cloned().fold(0.0_f64, f64::max);
        let has_mask = if images.iter().any(|img| img.mask == Some(true)) { 1.0 } else { 0.0 };
        let has_smask = if images.iter().any(|img| img.smask.map(|s| s != 0).unwrap_or(false)) { 1.0 } else { 0.0 };
        let mask_count = images.iter().filter(|img| img.mask == Some(true)).count() as f64;
        let smask_count = images.iter().filter(|img| img.smask.map(|s| s != 0).unwrap_or(false)).count() as f64;

        features.push("images.image_table_info.avg_height", avg_height);
        features.push("images.image_table_info.avg_size", avg_size);
        features.push("images.image_table_info.avg_width", avg_width);
        features.push("images.image_table_info.has_mask", has_mask);
        features.push("images.image_table_info.has_smask", has_smask);
        features.push("images.image_table_info.mask_count", mask_count);
        features.push("images.image_table_info.max_height", max_height);
        features.push("images.image_table_info.max_size", max_size);
        features.push("images.image_table_info.max_size_log",
            math::log_f64(max_size + 1.0, 10.0));
        features.push("images.image_table_info.max_width", max_width);
        features.push("images.image_table_info.smask_count", smask_count);
        features.push("images.image_table_info.total_count", total_count);
        features.push("images.image_table_info.total_count_log",
            math::log_f64(total_count + 1.0, 10.0));
        features.push("images.image_table_info.total_size", total_size);
        features.push("images.image_table_info.total_size_log",
            math::log_f64(total_size + 1.0, 10.0));
    }

    features
}
