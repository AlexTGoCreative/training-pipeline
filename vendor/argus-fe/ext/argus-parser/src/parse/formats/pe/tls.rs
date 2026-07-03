//! TLS (Thread Local Storage) extraction from PE binaries

use lief::pe::Binary as PEBinary;
use crate::types::pe::tls::TLSInfo;
use crate::utils::general::hex_encode;
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Extract TLS information from the PE binary
pub fn extract_tls(pe: &PEBinary, error_collector: &mut ErrorCollector) -> TLSInfo {
    let tls = collect_component_part(BinaryComponent::PETls, error_collector, || {
        pe.tls()
    });
    
    match tls {
        Some(tls) => {
            TLSInfo {
                callbacks: tls.callbacks(),
                sizeof_zero_fill: Some(tls.sizeof_zero_fill()),
                characteristics: Some(tls.characteristics()),
                addressof_raw_data: Some(tls.addressof_raw_data()),
                data_template: Some(hex_encode(tls.data_template())),
            }
        },
        None => TLSInfo::default(),
    }
}
