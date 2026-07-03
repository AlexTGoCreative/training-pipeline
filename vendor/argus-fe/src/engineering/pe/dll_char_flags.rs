//! Individual PE OptionalHeader DllCharacteristics bit-flag features
//! (category = "dll_char_flags")
//!
//! `engineering::pe::optional_header` only surfaces `dll_characteristics_list`
//! as an aggregate (count + known/unknown bins). This module explodes the same
//! list into one boolean feature per known IMAGE_DLLCHARACTERISTICS_* flag.

use crate::extractor::FeatureVector;
use argus_parser::PEData;

const DLL_CHARACTERISTIC_FLAGS: &[&str] = &[
    "HIGH_ENTROPY_VA",
    "DYNAMIC_BASE",
    "FORCE_INTEGRITY",
    "NX_COMPAT",
    "NO_ISOLATION",
    "NO_SEH",
    "NO_BIND",
    "APPCONTAINER",
    "WDM_DRIVER",
    "GUARD_CF",
    "TERMINAL_SERVER_AWARE",
];

pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(DLL_CHARACTERISTIC_FLAGS.len());
    let list = &pe_data.optional_header.dll_characteristics_list;

    for &flag in DLL_CHARACTERISTIC_FLAGS {
        let present = list.iter().any(|c| &c[..] == flag);
        features.push_owned(
            format!("dll_char_flags.dll_characteristics.{}", flag.to_lowercase()),
            if present { 1.0 } else { 0.0 },
        );
    }

    features
}
