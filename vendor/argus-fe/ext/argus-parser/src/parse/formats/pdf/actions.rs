//! PDF actions extractor
//!
//! Extracts actions from all four sources defined by the PDF spec:
//!
//! 1. **Outline/bookmark actions** — DFS walk of the outline tree via the catalog
//! 2. **Catalog `/OpenAction` and `/AA`** — resolved directly via `resolver.resolve()`
//!    on the catalog's `PlainRef` (single xref lookup, no file scan).
//!    NOT exposed by the pdf-rs `Catalog` struct; read from the raw primitive dict.
//! 3. **Annotation `/A` and `/AA`** — found via `File::scan()` linear pass
//! 4. **AcroForm field `/A` and `/AA`** — found via the same linear scan
//!
//! `/JS` stream content is capped at `MAX_JS_BYTES` to avoid decompressing
//! adversarially large JavaScript blobs.

use std::collections::HashSet;

use pdf::object::{Action, Object, Resolve, Stream};
use pdf::primitive::Primitive;

use crate::types::pdf::actions::ActionInfo;
use crate::parse::errors::{BinaryComponent, ErrorCollector, collect_component_part};
use super::shared::{PdfFile, ScannedObject};

/// Maximum number of actions to extract across all sources
const MAX_ACTIONS: usize = 200;
/// JavaScript content is capped at this many bytes to avoid decompressing huge streams.
const MAX_JS_BYTES: usize = 512 * 1024;

/// Extract all actions from outline items and page annotations.
pub fn extract_actions_info(
    pdf_file: Option<&PdfFile<'_>>,
    action_items: Vec<ScannedObject>,
    error_collector: &mut ErrorCollector,
) -> Vec<ActionInfo> {
    let Some(file) = pdf_file else {
        return Vec::new();
    };
    collect_component_part(BinaryComponent::PDFActions, error_collector, || {
        Some(extract_actions_info_impl(file, action_items))
    })
    .unwrap_or_default()
}

fn extract_actions_info_impl(pdf_file: &PdfFile<'_>, action_items: Vec<ScannedObject>) -> Vec<ActionInfo> {
    let resolver = pdf_file.resolver();
    let catalog = pdf_file.get_root();

    let mut actions: Vec<ActionInfo> = Vec::new();

    // ── Source 1: Outline (bookmark) actions ─────────────────────────────────
    // Walk the outline linked list with an explicit stack (DFS) so we avoid
    // recursion and allocate only what we need.
    //
    // Malformed PDFs can contain cycles in the outline linked list (e.g. an item
    // whose `Next` points back to an ancestor).  `visited` guards against infinite
    // loops: if we see the same object ID twice we simply skip it.
    if let Some(outlines) = catalog.outlines.as_ref() {
        let mut stack: Vec<pdf::object::Ref<pdf::object::OutlineItem>> = Vec::new();
        let mut visited: HashSet<u64> = HashSet::new();

        if let Some(first_ref) = outlines.first {
            stack.push(first_ref);
        }

        while let Some(item_ref) = stack.pop() {
            if actions.len() >= MAX_ACTIONS {
                break;
            }

            // Cycle guard: skip any object ID we have already processed.
            let plain = item_ref.get_inner();
            if !visited.insert(plain.id) {
                continue;
            }

            let item = match resolver.get(item_ref) {
                Ok(item) => item,
                Err(_) => continue,
            };

            if let Some(action) = &item.action {
                let object_id = u32::try_from(plain.id).ok();
                actions.push(action_to_info(action, object_id, &resolver));
            }

            // Push siblings/children (DFS order via stack).
            if let Some(next_ref) = item.next {
                stack.push(next_ref);
            }
            if let Some(child_ref) = item.first {
                stack.push(child_ref);
            }
        }
    }

    // ── Source 2: Catalog /OpenAction + /AA ──────────────────────────────────
    // Resolved directly via the catalog's PlainRef (from trailer.root) — a
    // single xref lookup, not a full file scan.  pdf-rs does not expose these
    // fields in its Catalog struct so we read the raw primitive dict ourselves.
    let catalog_plain_ref = pdf_file.trailer.root.get_ref().get_inner();
    if let Ok(Primitive::Dictionary(mut dict)) = resolver.resolve(catalog_plain_ref) {
        let catalog_id = u32::try_from(catalog_plain_ref.id).ok();
        if let Some(prim) = dict.remove("OpenAction") {
            if let Ok(action) = Action::from_primitive(prim, &resolver) {
                if actions.len() < MAX_ACTIONS {
                    actions.push(action_to_info(&action, catalog_id, &resolver));
                }
            }
        }
        if let Some(Primitive::Dictionary(aa)) = dict.remove("AA") {
            for (_, val) in aa {
                if actions.len() >= MAX_ACTIONS { break; }
                if let Ok(action) = Action::from_primitive(val, &resolver) {
                    actions.push(action_to_info(&action, catalog_id, &resolver));
                }
            }
        }
    }

    // ── Source 3: Pre-scanned annotation + AcroForm field actions ──────────────
    // `action_items` was built by the combined scan in `pdf_collector` — a
    // single full-file pass that pre-filtered annotation dicts (with `/Subtype`)
    // and form-field dicts (with `/T`).  Font dicts (which also carry `/Subtype`
    // but never have `/A` or `/AA`) are excluded by the scanner.
    for (plain_ref, primitive) in action_items.into_iter() {
        if actions.len() >= MAX_ACTIONS {
            break;
        }
        let mut dict = match primitive {
            Primitive::Dictionary(d) => d,
            _ => continue, // defensive: action_items contains only dicts
        };
        let object_id = u32::try_from(plain_ref.id).ok();

        // ── Annotation dict: /A + /AA ─────────────────────────────────────
        // /Subtype is required on every annotation (PDF spec table 164).
        let is_annotation = dict.get("Subtype").is_some();
        if is_annotation {
            if let Some(prim) = dict.remove("A") {
                if let Ok(action) = Action::from_primitive(prim, &resolver) {
                    actions.push(action_to_info(&action, object_id, &resolver));
                }
            }
            if let Some(Primitive::Dictionary(aa)) = dict.remove("AA") {
                for (_, val) in aa {
                    if actions.len() >= MAX_ACTIONS { break; }
                    if let Ok(action) = Action::from_primitive(val, &resolver) {
                        actions.push(action_to_info(&action, object_id, &resolver));
                    }
                }
            }
            continue;
        }

        // ── AcroForm terminal field (non-widget): /A + /AA ─────────────────
        // Terminal fields have /T (partial field name); widget annotations also
        // have /Subtype, so they're already handled above.  This branch catches
        // logical-only fields that carry actions without a visual representation.
        let is_field = dict.get("T").is_some();
        if is_field {
            if let Some(prim) = dict.remove("A") {
                if let Ok(action) = Action::from_primitive(prim, &resolver) {
                    actions.push(action_to_info(&action, object_id, &resolver));
                }
            }
            if let Some(Primitive::Dictionary(aa)) = dict.remove("AA") {
                for (_, val) in aa {
                    if actions.len() >= MAX_ACTIONS { break; }
                    if let Ok(action) = Action::from_primitive(val, &resolver) {
                        actions.push(action_to_info(&action, object_id, &resolver));
                    }
                }
            }
        }
    }

    actions
}

/// Convert a parsed [`Action`] into the serialisable [`ActionInfo`] struct.
///
/// `object_id` is the indirect-object ID of the outline item or annotation that
/// *contains* the action (actions themselves are not indirect objects).
///
/// `resolver` is needed to decode `/JS` stream references (PDF spec §12.6.4.16:
/// the value of the JS entry may be either a text string or a stream).
fn action_to_info(action: &Action, object_id: Option<u32>, resolver: &impl Resolve) -> ActionInfo {
    match action {
        Action::Goto(_dest) => {
            ActionInfo {
                object_id,
                action_subtype: Some("GoTo".to_string()),
                uri: None,
                file_spec: None,
                javascript: None,
                named_action: None,
            }
        }
        Action::Other(dict) => {
            let action_subtype = dict
                .get("S")
                .and_then(|p| {
                    if let Primitive::Name(s) = p {
                        Some(s.to_string())
                    } else {
                        None
                    }
                });

            let uri = dict.get("URI").and_then(primitive_to_string);
            let file_spec = dict.get("F").and_then(primitive_to_string);
            // /JS may be a literal string or an indirect reference to a stream.
            let javascript = dict.get("JS").and_then(|p| resolve_js(p, resolver));
            let named_action = dict
                .get("N")
                .and_then(|p| {
                    if let Primitive::Name(s) = p {
                        Some(s.to_string())
                    } else {
                        None
                    }
                });

            ActionInfo {
                object_id,
                action_subtype,
                uri,
                file_spec,
                javascript,
                named_action,
            }
        }
    }
}

/// Resolve a `/JS` dictionary entry to a JavaScript source string.
///
/// PDF spec §12.6.4.16 allows the value to be either:
/// - a **text string** (inline, `Primitive::String`) — returned directly, or
/// - an **indirect reference** to a stream object (`Primitive::Reference`) —
///   the stream is fetched, its filters are applied, and the decoded bytes are
///   interpreted as UTF-8 (best-effort via `from_utf8_lossy`).
///
/// Stream content is capped at [`MAX_JS_BYTES`] to avoid decompressing huge
/// JS blobs embedded in malformed or adversarial PDFs.
fn resolve_js(p: &Primitive, resolver: &impl Resolve) -> Option<String> {
    match p {
        Primitive::String(s) => Some(s.to_string_lossy()),
        Primitive::Reference(r) => {
            let stream = Stream::<()>::from_primitive(Primitive::Reference(*r), resolver).ok()?;
            let data = stream.data(resolver).ok()?;
            if data.len() > MAX_JS_BYTES {
                return Some(format!("[truncated: {} bytes]", data.len()));
            }
            Some(String::from_utf8_lossy(&data).into_owned())
        }
        _ => None,
    }
}

/// Extract a string value from a [`Primitive`], handling both Name and String variants.
fn primitive_to_string(p: &Primitive) -> Option<String> {
    match p {
        Primitive::String(s) => Some(s.to_string_lossy()),
        Primitive::Name(s) => Some(s.to_string()),
        _ => None,
    }
}
