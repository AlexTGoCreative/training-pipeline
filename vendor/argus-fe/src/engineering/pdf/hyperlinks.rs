//! Hyperlink feature extraction (category = "hyperlinks")
//!
//! Consumes `ParseResult.embedded_objects.hyperlinks` — URLs extracted from
//! document content (annotations, actions, raw text) that are not otherwise
//! turned into ML features (the `actions`/`action_content` modules only see
//! URIs attached to action dictionaries, not every hyperlink found in the doc).

use std::collections::HashSet;
use crate::extractor::FeatureVector;
use argus_parser::ParseResult;
use argus_parser::toolkit::{encoding, math, stats};

const NUM_MURMURHASH_BINS: u32 = 16;

const SUSPICIOUS_KEYWORDS: &[&str] = &[
    "login", "verify", "secure", "account", "update", "confirm", "signin", "banking",
];

const SUSPICIOUS_TLDS: &[&str] = &[
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".link", ".club",
];

fn extract_domain(url: &str) -> String {
    let mut s = url.trim();
    if let Some(after) = s.find("://").map(|i| &s[i + 3..]) {
        s = after;
    }
    let host = s.split('/').next().unwrap_or(s);
    let host = if host.starts_with('[') {
        host
    } else if let Some(colon) = host.rfind(':') {
        &host[..colon]
    } else {
        host
    };
    host.to_lowercase()
}

fn extract_scheme(url: &str) -> String {
    url.find("://").map(|i| url[..i].to_lowercase()).unwrap_or_default()
}

fn is_ip_literal(domain: &str) -> bool {
    (domain.split('.').count() == 4 && domain.split('.').all(|p| p.parse::<u8>().is_ok()))
        || domain.contains(':') // crude IPv6-literal check
}

pub fn extract(result: &ParseResult) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(30);

    let links = result.embedded_objects.as_ref()
        .and_then(|e| e.hyperlinks.as_deref())
        .unwrap_or(&[]);

    let total_count = links.len() as f64;
    let total_count_log = math::log_f64(total_count + 1.0, 10.0);

    let mut domains: Vec<String> = Vec::with_capacity(links.len());
    let mut tlds: Vec<String> = Vec::new();
    let mut lengths: Vec<f64> = Vec::new();
    let mut path_depths: Vec<f64> = Vec::new();
    let mut http_count = 0usize;
    let mut https_count = 0usize;
    let mut ftp_count = 0usize;
    let mut mailto_count = 0usize;
    let mut other_scheme_count = 0usize;
    let mut suspicious_keyword_count = 0usize;
    let mut suspicious_tld_count = 0usize;
    let mut ip_literal_count = 0usize;
    let mut punycode_count = 0usize;
    let mut port_count = 0usize;
    let mut query_count = 0usize;

    for link in links {
        let url = link.url.as_str();
        let lower = url.to_lowercase();
        lengths.push(url.chars().count() as f64);

        match extract_scheme(&lower).as_str() {
            "http" => http_count += 1,
            "https" => https_count += 1,
            "ftp" => ftp_count += 1,
            "mailto" => mailto_count += 1,
            "" => {}
            _ => other_scheme_count += 1,
        }

        let domain = extract_domain(url);
        if is_ip_literal(&domain) { ip_literal_count += 1; }
        if domain.contains("xn--") { punycode_count += 1; }
        if SUSPICIOUS_TLDS.iter().any(|tld| domain.ends_with(tld)) { suspicious_tld_count += 1; }
        if let Some(tld) = domain.rsplit('.').next() {
            if !tld.is_empty() && tld != domain {
                tlds.push(tld.to_string());
            }
        }

        if SUSPICIOUS_KEYWORDS.iter().any(|kw| lower.contains(kw)) {
            suspicious_keyword_count += 1;
        }

        let after_scheme = url.find("://").map(|i| &url[i + 3..]).unwrap_or(url);
        let host_part = after_scheme.split('/').next().unwrap_or("");
        if !host_part.starts_with('[') && host_part.contains(':') { port_count += 1; }
        if url.contains('?') { query_count += 1; }

        let path = if after_scheme.contains('/') {
            after_scheme.splitn(2, '/').nth(1).unwrap_or("")
        } else { "" };
        path_depths.push((path.matches('/').count() + if !path.is_empty() { 1 } else { 0 }) as f64);

        if !domain.is_empty() {
            domains.push(domain);
        }
    }

    let unique_domains: HashSet<&str> = domains.iter().map(String::as_str).collect();
    let unique_domain_ratio = if total_count > 0.0 { unique_domains.len() as f64 / total_count } else { 0.0 };

    let (domain_bins_avg, domain_bins_mode) = if !domains.is_empty() {
        let bins: Vec<i64> = domains.iter().map(|d| encoding::murmurhash_str(d, NUM_MURMURHASH_BINS) as i64).collect();
        (stats::avg_i64(&bins), stats::mode(&bins).unwrap_or(0) as f64)
    } else {
        (0.0, 0.0)
    };

    let (tld_bins_avg, tld_bins_mode) = if !tlds.is_empty() {
        let bins: Vec<i64> = tlds.iter().map(|t| encoding::murmurhash_str(t, NUM_MURMURHASH_BINS) as i64).collect();
        (stats::avg_i64(&bins), stats::mode(&bins).unwrap_or(0) as f64)
    } else {
        (0.0, 0.0)
    };

    let url_length_avg = if lengths.is_empty() { 0.0 } else { stats::avg_f64(&lengths) };
    let url_length_max = lengths.iter().cloned().fold(0.0_f64, f64::max);
    let path_depth_avg = if path_depths.is_empty() { 0.0 } else { stats::avg_f64(&path_depths) };
    let path_depth_max = path_depths.iter().cloned().fold(0.0_f64, f64::max);

    let domain_lengths: Vec<f64> = domains.iter().map(|d| d.chars().count() as f64).collect();
    let domain_length_avg = if domain_lengths.is_empty() { 0.0 } else { stats::avg_f64(&domain_lengths) };
    let domain_length_max = domain_lengths.iter().cloned().fold(0.0_f64, f64::max);
    let subdomain_counts: Vec<f64> = domains.iter()
        .map(|d| d.matches('.').count().saturating_sub(1) as f64)
        .collect();
    let subdomain_count_avg = if subdomain_counts.is_empty() { 0.0 } else { stats::avg_f64(&subdomain_counts) };
    let subdomain_count_max = subdomain_counts.iter().cloned().fold(0.0_f64, f64::max);
    let mailto_ratio = if total_count > 0.0 { mailto_count as f64 / total_count } else { 0.0 };

    // Emit in alphabetical order by feature name.
    features.push("hyperlinks.extract_hyperlink_info.domain_bins_avg", domain_bins_avg);
    features.push("hyperlinks.extract_hyperlink_info.domain_bins_mode", domain_bins_mode);
    features.push("hyperlinks.extract_hyperlink_info.domain_length_avg", domain_length_avg);
    features.push("hyperlinks.extract_hyperlink_info.domain_length_max", domain_length_max);
    features.push("hyperlinks.extract_hyperlink_info.has_hyperlinks", if total_count > 0.0 { 1.0 } else { 0.0 });
    features.push("hyperlinks.extract_hyperlink_info.has_ip_literal", if ip_literal_count > 0 { 1.0 } else { 0.0 });
    features.push("hyperlinks.extract_hyperlink_info.has_punycode", if punycode_count > 0 { 1.0 } else { 0.0 });
    features.push("hyperlinks.extract_hyperlink_info.has_suspicious_tld", if suspicious_tld_count > 0 { 1.0 } else { 0.0 });
    features.push("hyperlinks.extract_hyperlink_info.ip_literal_count", ip_literal_count as f64);
    features.push("hyperlinks.extract_hyperlink_info.mailto_ratio", mailto_ratio);
    features.push("hyperlinks.extract_hyperlink_info.path_depth_avg", path_depth_avg);
    features.push("hyperlinks.extract_hyperlink_info.path_depth_max", path_depth_max);
    features.push("hyperlinks.extract_hyperlink_info.punycode_count", punycode_count as f64);
    features.push("hyperlinks.extract_hyperlink_info.subdomain_count_avg", subdomain_count_avg);
    features.push("hyperlinks.extract_hyperlink_info.subdomain_count_max", subdomain_count_max);
    features.push("hyperlinks.extract_hyperlink_info.scheme_ftp_count", ftp_count as f64);
    features.push("hyperlinks.extract_hyperlink_info.scheme_http_count", http_count as f64);
    features.push("hyperlinks.extract_hyperlink_info.scheme_https_count", https_count as f64);
    features.push("hyperlinks.extract_hyperlink_info.scheme_mailto_count", mailto_count as f64);
    features.push("hyperlinks.extract_hyperlink_info.scheme_other_count", other_scheme_count as f64);
    features.push("hyperlinks.extract_hyperlink_info.suspicious_keyword_count", suspicious_keyword_count as f64);
    features.push("hyperlinks.extract_hyperlink_info.suspicious_tld_count", suspicious_tld_count as f64);
    features.push("hyperlinks.extract_hyperlink_info.tld_bins_avg", tld_bins_avg);
    features.push("hyperlinks.extract_hyperlink_info.tld_bins_mode", tld_bins_mode);
    features.push("hyperlinks.extract_hyperlink_info.total_count", total_count);
    features.push("hyperlinks.extract_hyperlink_info.total_count_log", total_count_log);
    features.push("hyperlinks.extract_hyperlink_info.unique_domain_count", unique_domains.len() as f64);
    features.push("hyperlinks.extract_hyperlink_info.unique_domain_ratio", unique_domain_ratio);
    features.push("hyperlinks.extract_hyperlink_info.url_length_avg", url_length_avg);
    features.push("hyperlinks.extract_hyperlink_info.url_length_max", url_length_max);
    features.push("hyperlinks.extract_hyperlink_info.url_with_port_count", port_count as f64);
    features.push("hyperlinks.extract_hyperlink_info.url_with_query_count", query_count as f64);

    features
}
