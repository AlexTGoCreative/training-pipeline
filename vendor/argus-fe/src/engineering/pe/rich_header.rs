//! Rich Header feature extraction for PE files
//!
//! Matches Python's `RichHeaderAggregator` with functions:
//!   - `rich_header_entry_info`  (9 features, alphabetical order)
//!   - `rich_header_info`        (1 feature)

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::toolkit::math;

// ---------------------------------------------------------------------------
// Known tool IDs (product IDs) — sorted for binary_search
// source: https://github.com/kirschju/richheader
// ---------------------------------------------------------------------------
const KNOWN_TOOL_IDS: &[u16] = &[
    1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 14, 15, 40, 45, 47, 83, 85, 104, 105,
    158, 170, 171, 257, 258, 259, 260, 261,
];

// ---------------------------------------------------------------------------
// Known build IDs — sorted for binary_search
// source: https://github.com/kirschju/richheader
// ---------------------------------------------------------------------------
const KNOWN_BUILD_IDS: &[u16] = &[
    3077, 8168, 8447, 8804, 9466, 21005, 21022, 21114, 21213, 21326,
    23026, 23506, 23918, 24210, 24213, 25017, 25506, 25507, 25542, 25831,
    25835, 26428, 26726, 27508, 27702, 27905, 28105, 28314, 28610, 28805,
    28806, 29110, 29333, 29334, 29910, 30133, 30319, 30401, 30501, 30704,
    30705, 30729, 31101, 31104, 31114, 31329, 31935, 31937, 32215, 32532,
    32535, 33135, 40219, 40310, 50727, 51106, 60315, 60610, 61030, 61219,
];

/// Mode on a pre-sorted slice — O(n), no allocation.
/// Min-tie-breaking is automatic: scanning in ascending order, we only update
/// on strictly greater count, so the first (minimum) tied key wins.
fn mode_sorted(sorted: &[u16]) -> u16 {
    if sorted.is_empty() {
        return 0;
    }
    let mut best = sorted[0];
    let mut best_count: usize = 1;
    let mut cur = sorted[0];
    let mut cur_count: usize = 1;
    for &v in &sorted[1..] {
        if v == cur {
            cur_count += 1;
        } else {
            cur = v;
            cur_count = 1;
        }
        if cur_count > best_count {
            best = cur;
            best_count = cur_count;
        }
    }
    best
}

/// Count unique values in a pre-sorted slice — O(n), no allocation.
fn unique_count_sorted(sorted: &[u16]) -> usize {
    if sorted.is_empty() {
        return 0;
    }
    1 + sorted.windows(2).filter(|w| w[0] != w[1]).count()
}

pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(12);
    let entries = &pe_data.rich_header.entries;

    // -----------------------------------------------------------------------
    // rich_header_entry_info  (9 features, alphabetical order matching Python CSV)
    // -----------------------------------------------------------------------

    if entries.is_empty() {
        features.push("rich_header.rich_header_entry_info.build_ids_mode", 0.0);
        features.push("rich_header.rich_header_entry_info.counts_avg", 0.0);
        features.push("rich_header.rich_header_entry_info.counts_max", 0.0);
        features.push("rich_header.rich_header_entry_info.counts_sum", 0.0);
        features.push("rich_header.rich_header_entry_info.ids_mode", 0.0);
        features.push("rich_header.rich_header_entry_info.known_build_ids_count", 0.0);
        features.push("rich_header.rich_header_entry_info.known_build_ids_ratio", 0.0);
        features.push("rich_header.rich_header_entry_info.known_ids_count", 0.0);
        features.push("rich_header.rich_header_entry_info.known_ids_ratio", 0.0);
        features.push("rich_header.rich_header_entry_info.unique_build_ids", 0.0);
        features.push("rich_header.rich_header_entry_info.unique_ids", 0.0);
    } else {
        let n = entries.len();

        // Single pass — collect all three vecs with known capacity
        let mut tool_ids: Vec<u16> = Vec::with_capacity(n);
        let mut build_ids: Vec<u16> = Vec::with_capacity(n);
        let mut counts: Vec<u32> = Vec::with_capacity(n);
        for e in entries {
            if let Some(id) = e.id       { tool_ids.push(id); }
            if let Some(bid) = e.build_id { build_ids.push(bid); }
            if let Some(c) = e.count     { counts.push(c); }
        }

        // counts stats — single pass
        let mut counts_sum: u32 = 0;
        let mut counts_max: u32 = 0;
        for &c in &counts {
            counts_sum += c;
            if c > counts_max { counts_max = c; }
        }
        let counts_avg = math::div_f64(counts_sum as f64, n as f64);

        // Sort in place — enables mode and unique count without extra allocations
        tool_ids.sort_unstable();
        build_ids.sort_unstable();

        let unique_ids   = unique_count_sorted(&tool_ids);
        let unique_build = unique_count_sorted(&build_ids);

        // binary_search on sorted KNOWN_* — O(log n) vs O(n) linear scan
        let known_ids_count       = tool_ids.iter().filter(|&&id| KNOWN_TOOL_IDS.binary_search(&id).is_ok()).count();
        let known_build_ids_count = build_ids.iter().filter(|&&id| KNOWN_BUILD_IDS.binary_search(&id).is_ok()).count();

        let known_ids_ratio = math::div_f64(known_ids_count as f64, tool_ids.len() as f64);
        let known_build_ids_ratio = math::div_f64(known_build_ids_count as f64, build_ids.len() as f64);

        features.push("rich_header.rich_header_entry_info.build_ids_mode",      mode_sorted(&build_ids) as f64);
        features.push("rich_header.rich_header_entry_info.counts_avg",          counts_avg);
        features.push("rich_header.rich_header_entry_info.counts_max",          counts_max as f64);
        features.push("rich_header.rich_header_entry_info.counts_sum",          counts_sum as f64);
        features.push("rich_header.rich_header_entry_info.ids_mode",            mode_sorted(&tool_ids) as f64);
        features.push("rich_header.rich_header_entry_info.known_build_ids_count", known_build_ids_count as f64);
        features.push("rich_header.rich_header_entry_info.known_build_ids_ratio", known_build_ids_ratio);
        features.push("rich_header.rich_header_entry_info.known_ids_count",     known_ids_count as f64);
        features.push("rich_header.rich_header_entry_info.known_ids_ratio",     known_ids_ratio);
        features.push("rich_header.rich_header_entry_info.unique_build_ids",    unique_build as f64);
        features.push("rich_header.rich_header_entry_info.unique_ids",          unique_ids as f64);
    }

    // -----------------------------------------------------------------------
    // rich_header_info  (1 feature)
    // -----------------------------------------------------------------------
    features.push("rich_header.rich_header_info.num_entries", entries.len() as f64);

    features
}
