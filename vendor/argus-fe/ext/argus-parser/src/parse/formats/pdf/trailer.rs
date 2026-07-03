//! PDF trailer extraction via the pdf crate
//!
//! Extracts trailer fields from the shared `PdfFile` parsed once in
//! `pdf_collector`.  Uses the high-level `file.trailer` struct which works
//! correctly for both traditional xref tables and cross-reference streams.

use crate::types::pdf::trailer::{TrailerInfo, TrailerRef};
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};
use crate::utils::general::hex_encode;
use super::shared::PdfFile;

pub fn extract_trailer(
    pdf_file: Option<&PdfFile<'_>>,
    error_collector: &mut ErrorCollector,
) -> Option<TrailerInfo> {
    collect_component_part(BinaryComponent::PDFTrailer, error_collector, || {
        Some(extract_trailer_impl(pdf_file?))
    })
}

fn extract_trailer_impl(file: &PdfFile<'_>) -> TrailerInfo {
    let t = &file.trailer;

    let size = (t.size > 0).then_some(t.size);
    let prev = t.prev_trailer_pos.map(|p| p as i64);

    let root_ref = Some(TrailerRef {});

    let encrypt_ref = t.encrypt_dict.as_ref().map(|_| TrailerRef {});

    let mut id = Vec::with_capacity(t.id.len());
    for s in &t.id {
        id.push(hex_encode(s.as_bytes()));
    }

    TrailerInfo {
        size,
        prev,
        root_ref,
        encrypt_ref,
        id: if id.is_empty() { None } else { Some(id) },
    }
}
