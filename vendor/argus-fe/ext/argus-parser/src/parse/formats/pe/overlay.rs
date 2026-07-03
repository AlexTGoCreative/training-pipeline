//! Overlay extraction from PE binaries

use lief::pe::Binary as PEBinary;
use crate::types::pe::overlay::OverlayInfo;
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Extract overlay information from the PE binary
pub fn extract_overlay(pe: &PEBinary, error_collector: &mut ErrorCollector) -> OverlayInfo {
    let mut result = OverlayInfo::default();
    
    let overlay_result = collect_component_part(BinaryComponent::PEOverlay, error_collector, || Some((pe.overlay(), pe.overlay_offset())));
    
    if let Some((overlay_data, offset)) = overlay_result {
        result.offset = Some(offset);
        result.size = Some(overlay_data.len() as u64);
    }
    
    result
}
