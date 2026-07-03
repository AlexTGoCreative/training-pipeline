//! PDF hyperlink extractor.
//!
//! Collects hyperlinks from multiple sources for maximum coverage
//! (critical for malware/phishing classification):
//!
//! 1. **Annotation `/A` actions** — Link annotations with `/A` dictionaries
//!    whose `/S` is `/URI` or `/GoToR`.  Standard clickable hyperlinks.
//!    Only `/Subtype = /Link` annotations are resolved (skips form widgets,
//!    stamps, etc. for ~5-10x speedup on form-heavy PDFs).
//!
//! 2. **Annotation `/AA` (Additional Actions)** — Trigger-based actions
//!    (open, close, mouse-enter, etc.) that malware uses to hide phishing URLs.
//!
//! 3. **`/Next` action chains** — A single action can chain via `/Next` to
//!    additional actions.  Bounded to depth 8 to prevent infinite loops.
//!
//! 4. **Catalog `/OpenAction` and `/AA`** — Document-level auto-execute actions.
//!
//! 5. **Scanned action items** — URI/GoToR actions found in the raw object scan
//!    (outline bookmarks, AcroForm fields, etc.) at zero extra I/O cost.
//!
//! Results are deduplicated by URL string and capped at `max_hyperlinks`.

use std::collections::HashSet;

use pdf::object::{PagesNode, Resolve};
use pdf::primitive::Primitive;

use crate::utils::hyperlink_extractor::ExtractedHyperlink;
use super::shared::{PdfFile, ScannedObject, SharedPage};

/// Maximum depth for /Next action chain traversal (prevents infinite loops).
const MAX_ACTION_CHAIN_DEPTH: usize = 8;

/// Extract hyperlinks from all PDF action sources.
///
/// Walks page annotations (filtered to `/Subtype = /Link`), catalog actions,
/// and pre-scanned action items from the object scan pass.
///
/// Returns at most `max_hyperlinks` unique URLs.  Returns an empty `Vec` when
/// `file` is `None` (upstream parse failed) or when no URI actions exist.
pub fn extract_hyperlinks(
    file: Option<&PdfFile<'_>>,
    pages: &[SharedPage],
    action_items: &[ScannedObject],
    max_hyperlinks: usize,
) -> Vec<ExtractedHyperlink> {
    if max_hyperlinks == 0 {
        return Vec::new();
    }

    let Some(file) = file else {
        return Vec::new();
    };

    let resolver = file.resolver();
    let mut results: Vec<ExtractedHyperlink> = Vec::with_capacity(max_hyperlinks.min(64));
    let mut seen_urls: HashSet<String> = HashSet::with_capacity(max_hyperlinks.min(64));

    // ── Source 1 & 2: Page annotations (/A and /AA on /Subtype=Link) ─────────
    for page_rc in pages {
        if results.len() >= max_hyperlinks {
            break;
        }

        let page = match &**page_rc {
            PagesNode::Leaf(p) => p,
            _ => continue,
        };

        let annot_list = match page.annotations.load(&resolver) {
            Ok(list) => list,
            Err(_) => continue,
        };

        for maybe_annot in annot_list.iter() {
            if results.len() >= max_hyperlinks {
                break;
            }

            let annot = &**maybe_annot;

            // Performance: skip non-Link annotations (form widgets, stamps, etc.)
            let is_link = matches!(
                annot.other.get("Subtype"),
                Some(Primitive::Name(n)) if n.as_str() == "Link"
            );
            if !is_link {
                continue;
            }

            // /A — primary action
            if let Some(action_prim) = annot.other.get("A") {
                if let Primitive::Dictionary(dict) = action_prim {
                    collect_action_chain_urls(dict, &mut results, &mut seen_urls, max_hyperlinks, 0);
                }
            }

            // /AA — additional (trigger-based) actions
            collect_aa_urls(&annot.other, &mut results, &mut seen_urls, max_hyperlinks);
        }
    }

    // ── Source 3: Catalog /OpenAction and /AA ─────────────────────────────────
    if results.len() < max_hyperlinks {
        let catalog_plain_ref = file.trailer.root.get_ref().get_inner();
        if let Ok(Primitive::Dictionary(mut dict)) = resolver.resolve(catalog_plain_ref) {
            // /OpenAction
            if let Some(Primitive::Dictionary(action_dict)) = dict.remove("OpenAction") {
                collect_action_chain_urls(&action_dict, &mut results, &mut seen_urls, max_hyperlinks, 0);
            }
            // /AA on catalog
            collect_aa_urls(&dict, &mut results, &mut seen_urls, max_hyperlinks);
        }
    }

    // ── Source 4: Scanned action items (outlines, AcroForm, etc.) ─────────────
    // These were already collected by the parallel scan pass — zero extra I/O.
    if results.len() < max_hyperlinks {
        for (_ref, prim) in action_items {
            if results.len() >= max_hyperlinks {
                break;
            }
            if let Primitive::Dictionary(dict) = prim {
                // Check /A key (annotation/widget style)
                if let Some(Primitive::Dictionary(a_dict)) = dict.get("A") {
                    collect_action_chain_urls(a_dict, &mut results, &mut seen_urls, max_hyperlinks, 0);
                }
                // Check /AA key
                collect_aa_urls(dict, &mut results, &mut seen_urls, max_hyperlinks);
                // The dict itself might be an action (e.g. outline action)
                if dict.get("S").is_some() {
                    collect_action_chain_urls(dict, &mut results, &mut seen_urls, max_hyperlinks, 0);
                }
            }
        }
    }

    results
}

/// Recursively collect URIs from an action dict and its `/Next` chain.
/// Bounded by `MAX_ACTION_CHAIN_DEPTH` to prevent infinite loops.
fn collect_action_chain_urls(
    dict: &pdf::primitive::Dictionary,
    results: &mut Vec<ExtractedHyperlink>,
    seen: &mut HashSet<String>,
    max: usize,
    depth: usize,
) {
    if depth > MAX_ACTION_CHAIN_DEPTH || results.len() >= max {
        return;
    }

    // Extract URI from this action
    if let Some(url) = extract_uri_from_action_dict(dict) {
        push_unique_url(url, results, seen);
    }

    // Follow /Next chain
    if results.len() >= max {
        return;
    }
    match dict.get("Next") {
        Some(Primitive::Dictionary(next)) => {
            collect_action_chain_urls(next, results, seen, max, depth + 1);
        }
        Some(Primitive::Array(arr)) => {
            for item in arr.iter() {
                if results.len() >= max {
                    break;
                }
                if let Primitive::Dictionary(d) = item {
                    collect_action_chain_urls(d, results, seen, max, depth + 1);
                }
            }
        }
        _ => {}
    }
}

/// Extract URLs from `/AA` (Additional Actions) dictionary.
/// Checks all trigger keys: /E (enter), /X (exit), /U (mouse-up),
/// /D (mouse-down), /Fo (focus), /Bl (blur), /O (open), /C (close).
fn collect_aa_urls(
    parent: &pdf::primitive::Dictionary,
    results: &mut Vec<ExtractedHyperlink>,
    seen: &mut HashSet<String>,
    max: usize,
) {
    let aa = match parent.get("AA") {
        Some(Primitive::Dictionary(d)) => d,
        _ => return,
    };

    // All defined /AA trigger keys (PDF spec Table 194 + 198)
    const TRIGGER_KEYS: &[&str] = &["E", "X", "U", "D", "Fo", "Bl", "O", "C", "PO", "PC", "PV", "PI"];

    for &key in TRIGGER_KEYS {
        if results.len() >= max {
            break;
        }
        if let Some(Primitive::Dictionary(action_dict)) = aa.get(key) {
            collect_action_chain_urls(action_dict, results, seen, max, 0);
        }
    }
}

/// Push a URL into results if not already seen and is scorable.
///
/// Excludes `mailto:`, `tel:`, and fragment-only anchors (`#...`)
/// which are not meaningful for URL-based malware scoring.
#[inline]
fn push_unique_url(url: String, results: &mut Vec<ExtractedHyperlink>, seen: &mut HashSet<String>) {
    if url.is_empty() { return; }
    let trimmed = url.trim();
    if trimmed.starts_with('#') { return; }
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("mailto:") { return; }
    if trimmed.len() >= 4 && trimmed[..4].eq_ignore_ascii_case("tel:") { return; }

    if seen.insert(url.clone()) {
        let scheme = extract_scheme_str(&url);
        results.push(ExtractedHyperlink {
            url,
            scheme,
            byte_offset_start: 0,
            byte_offset_end: 0,
        });
    }
}

/// Extract a URI from an action dictionary (/S = /URI or /S = /GoToR).
fn extract_uri_from_action_dict(dict: &pdf::primitive::Dictionary) -> Option<String> {
    let s = dict.get("S")?;
    let action_type = match s {
        Primitive::Name(n) => n.as_str(),
        _ => return None,
    };

    match action_type {
        "URI" => {
            dict.get("URI").and_then(|p| match p {
                Primitive::String(s) => {
                    let text = s.to_string_lossy();
                    if text.is_empty() { None } else { Some(text) }
                }
                _ => None,
            })
        }
        "GoToR" => {
            // /F can be a string, name, or FileSpec dictionary
            dict.get("F").and_then(|p| match p {
                Primitive::String(s) => {
                    let text = s.to_string_lossy();
                    if text.is_empty() { None } else { Some(text) }
                }
                Primitive::Name(n) => Some(n.as_str().to_string()),
                Primitive::Dictionary(fs) => {
                    // PDF FileSpec: prefer /UF (Unicode), fallback to /F
                    fs.get("UF").or(fs.get("F")).and_then(|inner| match inner {
                        Primitive::String(s) => {
                            let text = s.to_string_lossy();
                            if text.is_empty() { None } else { Some(text) }
                        }
                        _ => None,
                    })
                }
                _ => None,
            })
        }
        _ => None,
    }
}

/// Extract the scheme portion from a URL (everything before `:`)
fn extract_scheme_str(url: &str) -> String {
    url.find(':')
        .and_then(|pos| {
            let scheme = &url[..pos];
            if scheme.is_empty() {
                None
            } else if scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.') {
                Some(scheme.to_lowercase())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "unknown".to_string())
}
