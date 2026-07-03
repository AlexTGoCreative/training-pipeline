//! PDF object extractor
//!
//! Receives pre-scanned objects from `pdf_collector` and classifies each one
//! into one of five categories:
//!
//! * [`StreamObjectInfo`]     – any stream (non-classified)
//! * [`ObjectStreamInfo`]     – /Type /ObjStm  (compressed object streams)
//! * [`JavaScriptObjectInfo`] – action dicts with /S /JavaScript
//! * [`FormObjectInfo`]       – AcroForm field dicts (/FT present)
//! * [`EmbeddedFileInfo`]     – /Type /EmbeddedFile streams (+ linked file spec)
//!
//! Design constraints
//! ------------------
//! * Processes objects from the combined scan pass in `pdf_collector`; file-spec
//!   → embedded-file linkage is resolved in a second tiny loop over the (tiny)
//!   filespec accumulator.
//! * No unnecessary String allocations: name keys are matched as `&str`;
//!   `String::with_capacity` is used for every variable-length string.
//! * No `clone()` on large data; `hex_encode` defers allocation to one call.
//! * Every collected `Vec` uses an upfront capacity budget.

use std::collections::HashMap;

use pdf::primitive::{Dictionary, PdfString, Primitive};

use super::shared::ScannedObject;
use crate::parse::errors::{BinaryComponent, ErrorCollector, collect_component_part};
use crate::types::pdf::objects::{
    EmbeddedFileInfo, FormObjectInfo, JavaScriptObjectInfo, ObjectStreamInfo, ObjectsInfo,
    StreamObjectInfo,
};
use crate::utils::general::hex_encode;

// ─── extraction caps ────────────────────────────────────────────────────────

/// Per-category caps to keep the output bounded.
const MAX_STREAM_OBJECTS: usize = 200;
const MAX_OBJECT_STREAMS: usize = 100;
const MAX_JS_OBJECTS: usize = 50;
const MAX_FORM_OBJECTS: usize = 100;
const MAX_EMBEDDED_FILES: usize = 50;

// ─── public entry point ──────────────────────────────────────────────────────

/// Extract object-level information from the PDF.
///
/// Receives the pre-scanned `object_items` from the combined scan pass in
/// `pdf_collector` — no independent `file.scan()` call is made here.
/// Returns [`ObjectsInfo::default`] when `object_items` is empty (either the
/// PDF failed to parse or contained no classifiable objects).
pub fn extract_objects_info(
    object_items: Vec<ScannedObject>,
    error_collector: &mut ErrorCollector,
) -> ObjectsInfo {
    collect_component_part(BinaryComponent::PDFObjects, error_collector, || {
        Some(extract_objects_info_impl(object_items))
    })
    .unwrap_or_default()
}

// ─── internal implementation ─────────────────────────────────────────────────

fn extract_objects_info_impl(object_items: Vec<ScannedObject>) -> ObjectsInfo {
    // Small initial capacity that avoids many early reallocations without over-allocating.
    const INIT_CAP: usize = 16;

    let mut stream_objects: Vec<StreamObjectInfo> = Vec::with_capacity(INIT_CAP);
    let mut object_streams: Vec<ObjectStreamInfo> = Vec::with_capacity(INIT_CAP);
    let mut js_objects: Vec<JavaScriptObjectInfo> = Vec::with_capacity(INIT_CAP);
    let mut form_objects: Vec<FormObjectInfo> = Vec::with_capacity(INIT_CAP);
    let mut embedded_files: Vec<EmbeddedFileInfo> = Vec::with_capacity(INIT_CAP);

    // Map: embedded-file stream object_id (u32) → index in `embedded_files`.
    // Used to back-fill name / relationship from file-spec dicts.
    let mut ef_id_to_idx: HashMap<u32, usize> = HashMap::with_capacity(INIT_CAP);

    // Temporary store for file-spec info discovered before the corresponding
    // EmbeddedFile stream has been visited.
    // (ef_stream_obj_id, name, relationship)
    let mut pending_filespecs: Vec<(u32, Option<String>, Option<String>)> = Vec::new();

    // ── iterate pre-scanned objects ──────────────────────────────────────────
    // `object_items` was built by `do_combined_scan` in pdf_collector — a
    // single pass that cloned every stream and dict into this bucket.  No
    // second file.scan() call is needed here.
    for (plain_ref, prim) in object_items {

        // ObjNr = u64; truncate to u32 (practical: PDFs never have 4 billion objects).
        let obj_id = plain_ref.id as u32;
        // GenNr = u64; collect as u16 (generation numbers are tiny in practice).
        // Use `r#gen` because `gen` is a reserved keyword in Rust 2024 edition.
        let gen_nr = plain_ref.r#gen as u16;

        match prim {
            // ── streams ──────────────────────────────────────────────────────
            Primitive::Stream(ref stream) => {
                let dict = &stream.info;
                let type_name = name_from_dict(dict, "Type");

                match type_name.as_deref() {
                    // ── compressed object stream ──────────────────────────────
                    Some("ObjStm") => {
                        if object_streams.len() < MAX_OBJECT_STREAMS {
                            let n = dict
                                .get("N")
                                .and_then(|p| p.as_integer().ok())
                                .map(|v| v as i64);
                            let first = dict
                                .get("First")
                                .and_then(|p| p.as_integer().ok())
                                .map(|v| v as i64);

                            object_streams.push(ObjectStreamInfo {
                                compressed_objects_count: n,
                                first_object_offset: first,
                                contained_objects: None,
                            });
                        }
                    }

                    // ── embedded file stream ──────────────────────────────────
                    Some("EmbeddedFile") => {
                        if embedded_files.len() < MAX_EMBEDDED_FILES {
                            let mime_type = name_from_dict(dict, "Subtype");
                            let (size, creation_date, modification_date, checksum) =
                                extract_ef_params(dict);

                            let idx = embedded_files.len();
                            ef_id_to_idx.insert(obj_id, idx);

                            embedded_files.push(EmbeddedFileInfo {
                                name: None,         // filled in by file-spec pass
                                size,
                                creation_date,
                                modification_date,
                                checksum,
                                mime_type,
                                relationship: None, // filled in by file-spec pass
                            });
                        }
                    }

                    // ── other streams ─────────────────────────────────────────
                    _ => {
                        // Check for JavaScript stream (/Subtype /JavaScript)
                        let subtype_prim = dict.get("Subtype");
                        let is_js_subtype = matches!(
                            subtype_prim,
                            Some(Primitive::Name(n)) if n.as_str() == "JavaScript"
                        );
                        let has_js_key = dict.contains_key("JS");

                        if is_js_subtype || has_js_key {
                            if js_objects.len() < MAX_JS_OBJECTS {
                                // JS in a stream: code lives in the stream body;
                                // we don't decode it here.
                                js_objects.push(JavaScriptObjectInfo {
                                    object_id: Some(obj_id),
                                    code: None,
                                });
                            }
                        } else if stream_objects.len() < MAX_STREAM_OBJECTS {
                            let subtype = subtype_prim.and_then(|p| name_from_primitive(p));
                            let filter = filter_from_dict(dict);
                            let length = dict
                                .get("Length")
                                .and_then(|p| p.as_integer().ok())
                                .map(|v| v as i64);

                            stream_objects.push(StreamObjectInfo {
                                generation: Some(gen_nr),
                                obj_type: type_name,
                                subtype,
                                length,
                                filter,
                            });
                        }
                    }
                }
            }

            // ── plain dictionaries ────────────────────────────────────────────
            Primitive::Dictionary(ref dict) => {
                let type_name = name_from_dict(dict, "Type");

                // ── AcroForm field: has /FT ────────────────────────────────────
                let field_type = name_from_dict(dict, "FT");
                if field_type.is_some() && form_objects.len() < MAX_FORM_OBJECTS {
                    let field_name = dict
                        .get("T")
                        .and_then(|p| primitive_to_string(p));
                    let actions = {
                        let v = collect_aa_keys(dict);
                        if v.is_empty() { None } else { Some(v) }
                    };

                    form_objects.push(FormObjectInfo {
                        field_type,
                        field_name,
                        actions,
                    });
                    continue;
                }

                // ── JavaScript action: /S = /JavaScript ───────────────────────
                let is_js_action = name_from_dict(dict, "S")
                    .as_deref()
                    == Some("JavaScript");

                if is_js_action && js_objects.len() < MAX_JS_OBJECTS {
                    let code = dict
                        .get("JS")
                        .and_then(|p| match p {
                            Primitive::String(s) => pdf_string_to_opt_string(s),
                            _ => None,
                        });

                    js_objects.push(JavaScriptObjectInfo {
                        object_id: Some(obj_id),
                        code,
                    });
                    continue;
                }

                // ── File specification: /Type /Filespec with /EF ──────────────
                // Only match the canonical /Type value ("Filespec") or the
                // presence of /EF.  "/F" is a *filename key* inside a Filespec
                // dict, not a /Type value, so it must not be checked here.
                if type_name.as_deref() == Some("Filespec")
                    || dict.contains_key("EF")
                {
                    if let Some(Primitive::Dictionary(ef_dict)) = dict.get("EF") {
                        // /EF can have /F, /UF, /DOS, /Mac, /Unix
                        let ef_ref_id = ef_dict
                            .values()
                            .find_map(|p| match p {
                                Primitive::Reference(r) => Some(r.id as u32),
                                _ => None,
                            });

                        if let Some(ef_id) = ef_ref_id {
                            let name = dict
                                .get("UF")
                                .or_else(|| dict.get("F"))
                                .and_then(|p| primitive_to_string(p));
                            let relationship = dict
                                .get("AFRelationship")
                                .and_then(|p| name_from_primitive(p));

                            if let Some(idx) = ef_id_to_idx.get(&ef_id) {
                                // The EmbeddedFile stream was already seen.
                                let ef = &mut embedded_files[*idx];
                                if ef.name.is_none() {
                                    ef.name = name;
                                }
                                if ef.relationship.is_none() {
                                    ef.relationship = relationship;
                                }
                            } else {
                                // The EmbeddedFile stream hasn't been visited yet;
                                // remember for the post-loop pass.
                                pending_filespecs.push((ef_id, name, relationship));
                            }
                        }
                    }
                }
            }

            // All other primitive types are irrelevant for object classification.
            _ => {}
        }
    }

    // ── resolve forward-referenced file specs ────────────────────────────────
    for (ef_id, name, rel) in pending_filespecs {
        if let Some(&idx) = ef_id_to_idx.get(&ef_id) {
            let ef = &mut embedded_files[idx];
            if ef.name.is_none() {
                ef.name = name;
            }
            if ef.relationship.is_none() {
                ef.relationship = rel;
            }
        }
    }

    ObjectsInfo {
        stream_objects: if stream_objects.is_empty() { None } else { Some(stream_objects) },
        object_streams: if object_streams.is_empty() { None } else { Some(object_streams) },
        javascript_objects: if js_objects.is_empty() { None } else { Some(js_objects) },
        form_objects: if form_objects.is_empty() { None } else { Some(form_objects) },
        embedded_files: if embedded_files.is_empty() { None } else { Some(embedded_files) },
    }
}

// ─── helpers ─────────────────────────────────────────────────────────────────

/// Extract /Params sub-dict fields for an EmbeddedFile stream.
///
/// Returns `(size, creation_date, modification_date, checksum_hex)`.
fn extract_ef_params(
    dict: &Dictionary,
) -> (Option<i64>, Option<String>, Option<String>, Option<String>) {
    let params = match dict.get("Params") {
        Some(Primitive::Dictionary(d)) => d,
        _ => return (None, None, None, None),
    };

    let size = params.get("Size").and_then(|p| p.as_integer().ok()).map(|v| v as i64);

    let creation_date = params
        .get("CreationDate")
        .and_then(|p| primitive_to_string(p));

    let modification_date = params
        .get("ModDate")
        .and_then(|p| primitive_to_string(p));

    // /CheckSum is a raw MD5 hex string stored as a PdfString (16 binary bytes).
    // Use hex_encode so it is human-readable.
    let checksum = params.get("CheckSum").and_then(|p| match p {
        Primitive::String(s) => {
            let bytes = s.as_bytes();
            if bytes.is_empty() {
                None
            } else {
                Some(hex_encode(bytes))
            }
        }
        _ => None,
    });

    (size, creation_date, modification_date, checksum)
}

/// Collect the key names from the /AA (Additional Actions) dictionary of a form field.
///
/// Returns a `Vec<String>` of trigger keys (e.g. "E", "X", "D", "U", "K", …).
fn collect_aa_keys(dict: &Dictionary) -> Vec<String> {
    match dict.get("AA") {
        Some(Primitive::Dictionary(aa)) => {
            let mut keys = Vec::with_capacity(aa.len());
            for (name, _) in aa.iter() {
                keys.push(name.as_str().to_string());
            }
            keys
        }
        _ => Vec::new(),
    }
}

/// Get the first (or only) filter name from a stream dictionary.
///
/// /Filter can be a single Name or an Array of Names; we return the first.
fn filter_from_dict(dict: &Dictionary) -> Option<String> {
    match dict.get("Filter")? {
        Primitive::Name(n) => Some(n.as_str().to_string()),
        Primitive::Array(arr) => arr.iter().find_map(|p| match p {
            Primitive::Name(n) => Some(n.as_str().to_string()),
            _ => None,
        }),
        _ => None,
    }
}

/// Read a /Name entry from a dictionary and return it as an owned String.
#[inline]
fn name_from_dict(dict: &Dictionary, key: &str) -> Option<String> {
    name_from_primitive(dict.get(key)?)
}

/// Convert a `Primitive::Name` to an owned `String`.
#[inline]
fn name_from_primitive(p: &Primitive) -> Option<String> {
    match p {
        Primitive::Name(n) => Some(n.as_str().to_string()),
        _ => None,
    }
}

/// Convert any text-bearing `Primitive` to an owned `String`.
///
/// Handles `Name`, `String` (PDF text), and `Reference` (ignored).
fn primitive_to_string(p: &Primitive) -> Option<String> {
    match p {
        Primitive::Name(n) => Some(n.as_str().to_string()),
        Primitive::String(s) => pdf_string_to_opt_string(s),
        _ => None,
    }
}

/// Decode a `PdfString` to an owned `String` using best-effort conversion.
///
/// Delegates to [`PdfString::to_string_lossy`] which handles PDF-DocEncoding,
/// UTF-16BE (with BOM), and arbitrary byte sequences — unlike `from_utf8` which
/// silently drops any field whose bytes are not strict UTF-8.
#[inline]
fn pdf_string_to_opt_string(s: &PdfString) -> Option<String> {
    let text = s.to_string_lossy();
    if text.is_empty() { None } else { Some(text) }
}
