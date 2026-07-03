//! Per-section top-N slot features (category = "section_topn")
//!
//! `engineering::pe::sections` only reports aggregate statistics across all
//! sections. This module reports the top 10 sections (by raw size, descending)
//! as individual slots, so the model can see the shape of specific large
//! sections rather than only avg/max/sum. Missing slots (fewer than 10
//! sections) are zero-filled. Fixed-width output regardless of section count.

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::toolkit::encoding;

const NUM_MURMURHASH_BINS: u32 = 16;
const TOP_N: usize = 10;

pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(TOP_N * 4);
    let sections = &pe_data.sections;

    let mut indexed: Vec<(u64, &argus_parser::types::pe::sections::SectionInfo)> = sections.iter()
        .map(|s| (s.sizeof_raw_data.unwrap_or(0) as u64, s))
        .collect();
    indexed.sort_by(|a, b| b.0.cmp(&a.0));

    for slot in 0..TOP_N {
        let (raw_size, virtual_size, name_bin, is_executable) = match indexed.get(slot) {
            Some((raw_size, s)) => {
                let virtual_size = s.virtual_size.unwrap_or(0) as f64;
                let name_bin = s.name.as_deref()
                    .filter(|n| !n.trim().is_empty())
                    .map(|n| encoding::murmurhash_str(n.trim(), NUM_MURMURHASH_BINS) as f64)
                    .unwrap_or(0.0);
                let is_executable = if s.characteristics_list.iter().any(|&c| c == "MEM_EXECUTE") { 1.0 } else { 0.0 };
                (*raw_size as f64, virtual_size, name_bin, is_executable)
            }
            None => (0.0, 0.0, 0.0, 0.0),
        };

        features.push_owned(format!("section_topn.slot_{}.raw_size", slot), raw_size);
        features.push_owned(format!("section_topn.slot_{}.virtual_size", slot), virtual_size);
        features.push_owned(format!("section_topn.slot_{}.name_bin", slot), name_bin);
        features.push_owned(format!("section_topn.slot_{}.is_executable", slot), is_executable);
    }

    features
}
