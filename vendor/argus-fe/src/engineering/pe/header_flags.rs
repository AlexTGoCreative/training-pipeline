//! Individual PE header Characteristics bit-flag features (category = "header_flags")
//!
//! `engineering::pe::header` only surfaces `characteristics_list` as an
//! aggregate (count + unknown-value hash bins). This module explodes the same
//! list into one boolean feature per known IMAGE_FILE_* flag, so the model can
//! see specific flag combinations directly instead of only a count.

use crate::extractor::FeatureVector;
use argus_parser::PEData;

const CHARACTERISTIC_FLAGS: &[&str] = &[
    "RELOCS_STRIPPED",
    "EXECUTABLE_IMAGE",
    "LINE_NUMS_STRIPPED",
    "LOCAL_SYMS_STRIPPED",
    "AGGRESSIVE_WS_TRIM",
    "LARGE_ADDRESS_AWARE",
    "BYTES_REVERSED_LO",
    "BIT32_MACHINE",
    "DEBUG_STRIPPED",
    "REMOVABLE_RUN_FROM_SWAP",
    "NET_RUN_FROM_SWAP",
    "SYSTEM",
    "DLL",
    "UP_SYSTEM_ONLY",
    "BYTES_REVERSED_HI",
];

pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(CHARACTERISTIC_FLAGS.len());
    let list = &pe_data.header.characteristics_list;

    for &flag in CHARACTERISTIC_FLAGS {
        let present = list.iter().any(|&c| c == flag);
        features.push_owned(
            format!("header_flags.characteristics.{}", flag.to_lowercase()),
            if present { 1.0 } else { 0.0 },
        );
    }

    features
}
