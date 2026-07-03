//! Individual Rich Header known-build-id presence features
//! (category = "rich_header_ext")
//!
//! `engineering::pe::rich_header` only reports aggregate stats (mode, known
//! ratio, unique counts). This module reports presence of specific well-known
//! MSVC build IDs (compiler/toolset versions), so the model can see which
//! concrete compiler generations touched the binary rather than only an
//! aggregate "known ratio".

use crate::extractor::FeatureVector;
use argus_parser::PEData;

// A representative subset of well-known MSVC linker build IDs
// (source: https://github.com/kirschju/richheader), spanning VS6 through
// early VS2015 toolsets.
const KNOWN_BUILD_IDS_SUBSET: &[u16] = &[
    3077, 8168, 8447, 8804, 9466, 21005, 21022, 21114, 21213, 21326,
];

pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(KNOWN_BUILD_IDS_SUBSET.len() + 2);
    let entries = &pe_data.rich_header.entries;

    let build_ids: std::collections::HashSet<u16> = entries.iter()
        .filter_map(|e| e.build_id)
        .collect();

    let mut hit_count = 0.0;
    for &id in KNOWN_BUILD_IDS_SUBSET {
        let present = build_ids.contains(&id);
        if present { hit_count += 1.0; }
        features.push_owned(
            format!("rich_header_ext.known_build_id.{}", id),
            if present { 1.0 } else { 0.0 },
        );
    }

    features.push("rich_header_ext.summary.known_subset_hit_count", hit_count);
    features.push("rich_header_ext.summary.has_any_known_subset_hit", if hit_count > 0.0 { 1.0 } else { 0.0 });

    features
}
