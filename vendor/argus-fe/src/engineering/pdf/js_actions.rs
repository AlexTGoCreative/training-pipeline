//! Adobe-JS-API abuse indicators from raw `/S /JavaScript` object dicts (category = "js_actions")
//!
//! `engineering::pdf::objects`'s `javascript_objects` section already reports
//! count/length stats for this source, and `engineering::pdf::action_content`
//! already scores generic obfuscation signals (eval/unescape/fromCharCode) on
//! the separate action-tree JS source. This module targets a different,
//! not-yet-covered signal: use of specific Adobe Acrobat JavaScript API calls
//! that are common in malicious PDF exploitation (privilege-escalation,
//! data-exfiltration, or process-spawning primitives).

use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::{encoding, math, stats};

const NUM_MURMURHASH_BINS: u32 = 16;

const SUSPICIOUS_API_CALLS: &[&str] = &[
    "activexobject", "wscript.shell", "app.alert", "exportdataobject", "util.printf", "spawnprocess",
];

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(13);
    let js_objects = pdf.objects.javascript_objects.as_deref().unwrap_or(&[]);

    let codes: Vec<&str> = js_objects.iter()
        .filter_map(|js| js.code.as_deref())
        .filter(|c| !c.trim().is_empty())
        .collect();

    let mut per_keyword_counts = [0usize; SUSPICIOUS_API_CALLS.len()];
    for code in &codes {
        let lower = code.to_lowercase();
        for (i, kw) in SUSPICIOUS_API_CALLS.iter().enumerate() {
            per_keyword_counts[i] += lower.matches(kw).count();
        }
    }
    let total_suspicious_hits: usize = per_keyword_counts.iter().sum();

    for (kw, count) in SUSPICIOUS_API_CALLS.iter().zip(per_keyword_counts.iter()) {
        let clean_name = kw.replace(['.', '(', ')'], "_");
        features.push_owned(format!("js_actions.extract_api_abuse.{}_count", clean_name), *count as f64);
    }

    let (code_bins_avg, code_bins_mode) = if !codes.is_empty() {
        let bins: Vec<i64> = codes.iter().map(|c| encoding::murmurhash_str(c, NUM_MURMURHASH_BINS) as i64).collect();
        (stats::avg_i64(&bins), stats::mode(&bins).unwrap_or(0) as f64)
    } else {
        (0.0, 0.0)
    };

    features.push("js_actions.extract_api_abuse.has_suspicious_api_call", if total_suspicious_hits > 0 { 1.0 } else { 0.0 });
    features.push("js_actions.extract_api_abuse.total_suspicious_hits", total_suspicious_hits as f64);
    features.push("js_actions.extract_api_abuse.total_suspicious_hits_log", math::log_f64(total_suspicious_hits as f64 + 1.0, 10.0));
    features.push("js_actions.extract_api_abuse.code_bins_avg", code_bins_avg);
    features.push("js_actions.extract_api_abuse.code_bins_mode", code_bins_mode);
    features.push("js_actions.extract_api_abuse.raw_js_object_count", codes.len() as f64);

    features
}
