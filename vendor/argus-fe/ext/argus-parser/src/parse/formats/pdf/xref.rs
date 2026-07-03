//! PDF cross-reference table extraction
//!
//! Extracts xref entries from the raw PDF bytes using the pdf crate's
//! low-level `Backend` trait.  Trailer extraction is handled separately
//! in `trailer.rs` via the high-level `PdfFile`.

use crate::types::pdf::xref::{XrefInfo, XrefSection, XrefEntry};
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Maximum number of xref entries to extract across all sections
const MAX_XREF_ENTRIES: usize = 100;

/// Extract cross-reference table information from PDF document
pub fn extract_xref_info(pdf_data: &[u8], error_collector: &mut ErrorCollector) -> XrefInfo {
    let (xref, total_active) = collect_component_part(BinaryComponent::PDFXref, error_collector, || {
        Some(extract_xref_info_impl(pdf_data))
    })
    .unwrap_or_else(|| (XrefInfo::default(), 0));

    if total_active > MAX_XREF_ENTRIES {
        error_collector.add_warning(
            format!(
                "PDF contains {} xref entries, limiting extraction to first {} for performance",
                total_active, MAX_XREF_ENTRIES
            ),
            None,
        );
    }

    xref
}

/// Internal implementation of xref extraction using pdf-rs.
/// Returns (XrefInfo, total_active).
fn extract_xref_info_impl(pdf_data: &[u8]) -> (XrefInfo, usize) {
    use pdf::backend::Backend;
    use pdf::object::NoResolve;

    let start_offset = match pdf_data.locate_start_offset() {
        Ok(offset) => offset,
        Err(_) => return (XrefInfo::empty(), 0),
    };

    let (xref_table, trailer_dict) = match pdf_data.read_xref_table_and_trailer(start_offset, &NoResolve) {
        Ok((table, trailer)) => (table, trailer),
        Err(_) => return (XrefInfo::empty(), 0),
    };

    let mut xref_info = XrefInfo::empty();

    xref_info.uses_xref_streams = trailer_dict.get("Type")
        .and_then(|t| t.as_name().ok())
        .map(|name| name == "XRef")
        .unwrap_or(false);

    let mut total_active: usize = 0;
    let mut entries_collected: usize = 0;
    let mut last_id: u32 = 0;
    let mut current_section: Option<XrefSection> = None;
    let mut sections_vec: Vec<XrefSection> = Vec::new();

    for obj_id in xref_table.iter() {
        total_active += 1;

        if entries_collected < MAX_XREF_ENTRIES {
            if current_section.is_none() || obj_id > last_id + 1 {
                if let Some(sec) = current_section.take() {
                    sections_vec.push(sec);
                }
                let mut sec = XrefSection::new(obj_id);
                sec.entries = Some(Vec::with_capacity(MAX_XREF_ENTRIES - entries_collected));
                current_section = Some(sec);
            }
            last_id = obj_id;

            if let Ok(xref_entry) = xref_table.get(obj_id as u64) {
                let entry = match xref_entry {
                    pdf::xref::XRef::Raw { pos, gen_nr } => XrefEntry::normal(u32::try_from(pos).unwrap_or(u32::MAX), gen_nr as u16),
                    pdf::xref::XRef::Stream { stream_id, index } => XrefEntry::compressed(stream_id as u32, index as u16),
                    _ => continue,
                };
                current_section.as_mut().unwrap().entries.as_mut().unwrap().push(entry);
                entries_collected += 1;
            }
        }
    }

    if let Some(sec) = current_section.take() {
        let non_empty = sec.entries.as_ref().map_or(false, |e| !e.is_empty());
        if non_empty {
            sections_vec.push(sec);
        }
    }

    xref_info.sections = if sections_vec.is_empty() { None } else { Some(sections_vec) };
    xref_info.total_size = total_active as u32;
    (xref_info, total_active)
}
