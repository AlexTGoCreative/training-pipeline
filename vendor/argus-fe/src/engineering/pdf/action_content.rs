//! Deep action content analysis (category = "action_content")
//!
//! URI structural properties, JS obfuscation indicators, named-action
//! distribution, and file-spec target classification.

use std::collections::HashSet;
use crate::extractor::FeatureVector;
use argus_parser::PDFData;
use argus_parser::toolkit::{encoding, math, sequence, stats};

const NUM_MURMURHASH_BINS: u32 = 16;

const PHISHING_TLDS: &[&str] = &[
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top",
    ".click", ".link", ".club", ".online", ".site",
];

const NAMED_KNOWN: &[&str] = &["nextpage", "prevpage", "firstpage", "lastpage", "print", "close"];

const EXEC_EXTENSIONS: &[&str] = &[
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".wsf",
    ".scr", ".pif", ".com", ".jar", ".hta", ".reg",
];

/// Lightweight URI host extraction (no external deps)
fn extract_domain(uri: &str) -> String {
    let mut s = uri.trim();
    if let Some(after) = s.find("://").map(|i| &s[i + 3..]) {
        s = after;
    }
    let host = s.split('/').next().unwrap_or(s);
    // Strip port
    let host = if host.starts_with('[') {
        host
    } else if let Some(colon) = host.rfind(':') {
        &host[..colon]
    } else {
        host
    };
    host.to_lowercase()
}

fn is_ipv4(s: &str) -> bool {
    s.split('.').count() == 4 && s.split('.').all(|p| p.parse::<u8>().is_ok())
}

pub fn extract(pdf: &PDFData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(40);
    let actions = pdf.actions.as_deref().unwrap_or(&[]);

    // ── extract_filespec_analysis ──
    {
        let filespecs: Vec<&str> = actions.iter()
            .filter_map(|a| a.file_spec.as_deref().filter(|s| !s.is_empty()))
            .collect();
        let filespec_count = filespecs.len();
        let mut exe_count: usize = 0;
        let mut relative_count: usize = 0;
        let mut unc_count: usize = 0;

        for fs in &filespecs {
            let lower = fs.to_lowercase();
            if EXEC_EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) { exe_count += 1; }
            if fs.starts_with("\\\\") { unc_count += 1; }
            else if !fs.starts_with('/') && !(fs.len() > 1 && fs.as_bytes()[1] == b':') {
                relative_count += 1;
            }
        }

        features.push("action_content.extract_filespec_analysis.exe_file_spec_count", exe_count as f64);
        features.push("action_content.extract_filespec_analysis.file_spec_count", filespec_count as f64);
        features.push("action_content.extract_filespec_analysis.has_executable_file_spec",
            if exe_count > 0 { 1.0 } else { 0.0 });
        features.push("action_content.extract_filespec_analysis.has_unc_path",
            if unc_count > 0 { 1.0 } else { 0.0 });
        features.push("action_content.extract_filespec_analysis.relative_path_count", relative_count as f64);
        features.push("action_content.extract_filespec_analysis.unc_path_count", unc_count as f64);
    }

    // ── extract_js_complexity ──
    {
        let js_scripts: Vec<&str> = actions
            .iter()
            .filter_map(|a| a.javascript.as_deref())
            .filter(|s| !s.is_empty())
            .collect();
        let script_count = js_scripts.len();
        let mut eval_count: usize = 0;
        let mut unescape_count: usize = 0;
        let mut fromcharcode_count: usize = 0;
        let mut document_write_count: usize = 0;
        let mut var_counts: Vec<f64> = Vec::new();
        let mut comment_counts: Vec<f64> = Vec::new();
        let mut token_counts: Vec<f64> = Vec::new();

        for js in &js_scripts {
            let lower = js.to_lowercase();
            eval_count            += lower.matches("eval(").count();
            unescape_count        += lower.matches("unescape(").count();
            fromcharcode_count    += lower.matches("fromcharcode(").count();
            document_write_count  += lower.matches("document.write(").count();
            var_counts.push(lower.matches("var ").count() as f64);
            comment_counts.push((lower.matches("//").count() + lower.matches("/*").count()) as f64);
            token_counts.push(js.split_whitespace().count() as f64);
        }

        // Python `sum(len(s))` on decoded `str` = Unicode scalar count (same as
        // `argus_parser.toolkit.sequence.len` / `len_str`). Do not use `s.len()` — that is UTF-8
        // bytes and is larger whenever `/JS` text contains non-ASCII (e.g. +4 for four U+00xx chars).
        let total_js_len: usize = js_scripts.iter().map(|s| sequence::len_str(s)).sum();
        let total_signals = eval_count + unescape_count + fromcharcode_count + document_write_count;

        features.push("action_content.extract_js_complexity.avg_script_token_count",
            if token_counts.is_empty() { 0.0 } else { stats::avg_f64(&token_counts) });
        features.push("action_content.extract_js_complexity.avg_vars_per_script",
            if var_counts.is_empty() { 0.0 } else { stats::avg_f64(&var_counts) });
        features.push("action_content.extract_js_complexity.document_write_count", document_write_count as f64);
        features.push("action_content.extract_js_complexity.eval_count", eval_count as f64);
        features.push("action_content.extract_js_complexity.fromcharcode_count", fromcharcode_count as f64);
        features.push("action_content.extract_js_complexity.js_script_count", script_count as f64);
        features.push("action_content.extract_js_complexity.max_script_token_count",
            token_counts.iter().cloned().fold(0.0_f64, f64::max));
        features.push("action_content.extract_js_complexity.obfuscation_score",
            if total_js_len > 0 { total_signals as f64 / total_js_len as f64 } else { 0.0 });
        features.push("action_content.extract_js_complexity.obfuscation_signal_count", total_signals as f64);
        features.push("action_content.extract_js_complexity.script_comment_count",
            comment_counts.iter().sum::<f64>());
        features.push("action_content.extract_js_complexity.total_js_length", total_js_len as f64);
        features.push("action_content.extract_js_complexity.total_js_length_log",
            math::log_f64(total_js_len as f64 + 1.0, 10.0));
        features.push("action_content.extract_js_complexity.unescape_count", unescape_count as f64);
    }

    // ── extract_named_actions ──
    {
        let named_values: Vec<String> = actions.iter()
            .filter_map(|a| a.named_action.as_deref())
            .map(|s| s.to_lowercase())
            .collect();
        let total_named = named_values.len();

        if !named_values.is_empty() {
            let bins: Vec<i64> = named_values.iter()
                .map(|s| encoding::murmurhash_str(s, NUM_MURMURHASH_BINS) as i64)
                .collect();
            features.push("action_content.extract_named_actions.named_bins_avg", stats::avg_i64(&bins));
            features.push("action_content.extract_named_actions.named_bins_mode",
                stats::mode(&bins).unwrap_or(0) as f64);
        } else {
            features.push("action_content.extract_named_actions.named_bins_avg", 0.0);
            features.push("action_content.extract_named_actions.named_bins_mode", 0.0);
        }

        features.push("action_content.extract_named_actions.named_firstpage_count",
            named_values.iter().filter(|s| s.as_str() == "firstpage").count() as f64);
        features.push("action_content.extract_named_actions.named_lastpage_count",
            named_values.iter().filter(|s| s.as_str() == "lastpage").count() as f64);
        features.push("action_content.extract_named_actions.named_nextpage_count",
            named_values.iter().filter(|s| s.as_str() == "nextpage").count() as f64);
        features.push("action_content.extract_named_actions.named_prevpage_count",
            named_values.iter().filter(|s| s.as_str() == "prevpage").count() as f64);
        features.push("action_content.extract_named_actions.named_print_count",
            named_values.iter().filter(|s| s.as_str() == "print").count() as f64);
        features.push("action_content.extract_named_actions.named_unknown_count",
            named_values.iter().filter(|s| !NAMED_KNOWN.contains(&s.as_str())).count() as f64);
        features.push("action_content.extract_named_actions.total_named_count", total_named as f64);
    }

    // ── extract_uri_analysis ──
    {
        let uri_strings: Vec<&str> = actions.iter()
            .filter_map(|a| a.uri.as_deref())
            .collect();
        let uri_count = uri_strings.len();
        let mut unique_domains: HashSet<String> = HashSet::new();
        let mut ip_count: usize = 0;
        let mut localhost_count: usize = 0;
        let mut port_count: usize = 0;
        let mut http_count: usize = 0;
        let mut https_count: usize = 0;
        let mut query_count: usize = 0;
        let mut suspicious_tld_count: usize = 0;
        let mut path_depths: Vec<f64> = Vec::new();

        for uri in &uri_strings {
            let lower = uri.to_lowercase();
            if lower.starts_with("http://") { http_count += 1; }
            else if lower.starts_with("https://") { https_count += 1; }

            let domain = extract_domain(uri);
            if is_ipv4(&domain) { ip_count += 1; }
            if domain == "localhost" || domain == "127.0.0.1" || domain == "::1" {
                localhost_count += 1;
            }

            // Port detection
            let after_scheme = if let Some(i) = uri.find("://") { &uri[i + 3..] } else { uri };
            let host_part = after_scheme.split('/').next().unwrap_or("");
            if !host_part.starts_with('[') && host_part.contains(':') { port_count += 1; }

            if uri.contains('?') { query_count += 1; }
            if PHISHING_TLDS.iter().any(|tld| domain.ends_with(tld)) { suspicious_tld_count += 1; }

            // Path depth
            let path = if after_scheme.contains('/') {
                after_scheme.splitn(2, '/').nth(1).unwrap_or("")
            } else { "" };
            path_depths.push((path.matches('/').count() + if !path.is_empty() { 1 } else { 0 }) as f64);

            unique_domains.insert(domain);
        }

        if !unique_domains.is_empty() {
            let bins: Vec<i64> = unique_domains.iter()
                .map(|d| encoding::murmurhash_str(d, NUM_MURMURHASH_BINS) as i64)
                .collect();
            features.push("action_content.extract_uri_analysis.domain_bins_avg", stats::avg_i64(&bins));
            features.push("action_content.extract_uri_analysis.domain_bins_max",
                *bins.iter().max().unwrap() as f64);
            features.push("action_content.extract_uri_analysis.domain_bins_mode",
                stats::mode(&bins).unwrap_or(0) as f64);
        } else {
            features.push("action_content.extract_uri_analysis.domain_bins_avg", 0.0);
            features.push("action_content.extract_uri_analysis.domain_bins_max", 0.0);
            features.push("action_content.extract_uri_analysis.domain_bins_mode", 0.0);
        }

        features.push("action_content.extract_uri_analysis.suspicious_tld_count", suspicious_tld_count as f64);
        features.push("action_content.extract_uri_analysis.uri_count", uri_count as f64);
        features.push("action_content.extract_uri_analysis.uri_http_count", http_count as f64);
        features.push("action_content.extract_uri_analysis.uri_https_count", https_count as f64);
        features.push("action_content.extract_uri_analysis.uri_localhost_count", localhost_count as f64);
        features.push("action_content.extract_uri_analysis.uri_path_depth_avg",
            if path_depths.is_empty() { 0.0 } else { stats::avg_f64(&path_depths) });
        features.push("action_content.extract_uri_analysis.uri_path_depth_max",
            path_depths.iter().cloned().fold(0.0_f64, f64::max));
        features.push("action_content.extract_uri_analysis.uri_unique_domain_count", unique_domains.len() as f64);
        features.push("action_content.extract_uri_analysis.uri_with_ip_count", ip_count as f64);
        features.push("action_content.extract_uri_analysis.uri_with_port_count", port_count as f64);
        features.push("action_content.extract_uri_analysis.uri_with_query_count", query_count as f64);
    }

    features
}
