//! Resource section feature extraction for PE files
//!
//! Replicates the Python resources.py implementation exactly.
//! Two sub-extractors:
//!   - resource_info      : 17 features (presence flags + manifest analysis)
//!   - resource_tree_info : 24 features (structural/size tree features)

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::types::pe::resources::ResourceNode;
use argus_parser::toolkit::{encoding, math, sequence, stats};
use std::collections::HashSet;

/// Standard Windows resource type IDs (from winuser.h)
const KNOWN_RESOURCE_TYPE_IDS: &[u32] = &[
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 16, 17, 19, 20, 21, 22, 23, 24,
];

const NUM_MURMURHASH_BINS: u32 = 16;

/// Recursively collect all nodes from a resource tree node (including the node itself).
fn flatten_tree<'a>(node: &'a ResourceNode, out: &mut Vec<&'a ResourceNode>) {
    out.push(node);
    for child in &node.children {
        flatten_tree(child, out);
    }
}

/// Extract resource features from PE data
pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(41);
    let res = &pe_data.resources;

    // =========================================================================
    // resource_info — 17 features (alphabetical)
    // =========================================================================

    let has_accelerator  = if res.has_accelerator.unwrap_or(false)  { 1.0_f64 } else { 0.0 };
    let has_dialogs      = if res.has_dialogs.unwrap_or(false)      { 1.0_f64 } else { 0.0 };
    let has_html         = if res.has_html.unwrap_or(false)         { 1.0_f64 } else { 0.0 };
    let has_icons        = if res.has_icons.unwrap_or(false)        { 1.0_f64 } else { 0.0 };
    let has_manifest     = if res.has_manifest.unwrap_or(false)     { 1.0_f64 } else { 0.0 };
    let has_string_table = if res.has_string_table.unwrap_or(false) { 1.0_f64 } else { 0.0 };
    let has_version      = if res.has_version.unwrap_or(false)      { 1.0_f64 } else { 0.0 };

    features.push("resources.resource_info.has_accelerator",  has_accelerator);
    features.push("resources.resource_info.has_dialogs",      has_dialogs);
    features.push("resources.resource_info.has_html",         has_html);
    features.push("resources.resource_info.has_icons",        has_icons);
    features.push("resources.resource_info.has_manifest",     has_manifest);

    // Manifest content analysis
    let has_content = res.manifest.as_ref().map_or(false, |m| !m.is_empty());
    features.push("resources.resource_info.has_manifest_content", if has_content { 1.0 } else { 0.0 });

    features.push("resources.resource_info.has_resource_tree", if res.resource_tree.is_some() { 1.0 } else { 0.0 });

    features.push("resources.resource_info.has_string_table", has_string_table);
    features.push("resources.resource_info.has_version",      has_version);

    let manifest_len = if has_content { res.manifest.as_ref().unwrap().chars().count() } else { 0 };
    features.push("resources.resource_info.manifest_length",     manifest_len as f64);
    features.push("resources.resource_info.manifest_length_log", math::log_f64((manifest_len + 1) as f64, 10.0));

    // Manifest token analysis
    if has_content {
        let manifest_s = res.manifest.as_ref().unwrap();
        let raw = sequence::split_by_char(manifest_s, " ");
        // Borrow &str from raw (trim returns a sub-slice, no re-allocation)
        let tokens: Vec<&str> = raw.iter()
            .map(|t| t.trim())
            .filter(|t| !t.is_empty())
            .collect();

        let num_tokens    = tokens.len();
        let unique_tokens = tokens.iter().collect::<HashSet<_>>().len();

        if !tokens.is_empty() {
            let mut token_bins_sum = 0_i64;
            let token_bins: Vec<i64> = tokens.iter()
                .map(|t| {
                    let bin = encoding::murmurhash_str(t, NUM_MURMURHASH_BINS) as i64;
                    token_bins_sum = math::add_i64(token_bins_sum, bin);
                    bin
                })
                .collect();
            // Compute avg — sum accumulated during iteration
            let bins_avg = math::div_f64(token_bins_sum as f64, token_bins.len() as f64);
            features.push("resources.resource_info.manifest_num_tokens",      num_tokens    as f64);
            features.push("resources.resource_info.manifest_token_bins_avg",  bins_avg);
            features.push("resources.resource_info.manifest_token_bins_max",  token_bins.iter().copied().max().unwrap_or(0) as f64);
            features.push("resources.resource_info.manifest_token_bins_mode", stats::mode(&token_bins).unwrap_or(0) as f64);
            features.push("resources.resource_info.manifest_unique_tokens",   unique_tokens as f64);
        } else {
            features.push("resources.resource_info.manifest_num_tokens",      num_tokens    as f64);
            features.push("resources.resource_info.manifest_token_bins_avg",  0.0);
            features.push("resources.resource_info.manifest_token_bins_max",  0.0);
            features.push("resources.resource_info.manifest_token_bins_mode", 0.0);
            features.push("resources.resource_info.manifest_unique_tokens",   unique_tokens as f64);
        }
    } else {
        features.push("resources.resource_info.manifest_num_tokens",      0.0);
        features.push("resources.resource_info.manifest_token_bins_avg",  0.0);
        features.push("resources.resource_info.manifest_token_bins_max",  0.0);
        features.push("resources.resource_info.manifest_token_bins_mode", 0.0);
        features.push("resources.resource_info.manifest_unique_tokens",   0.0);
    }

    // resource_type_count = sum of the 7 boolean type flags
    let resource_type_count = has_accelerator + has_dialogs + has_html + has_icons
        + has_manifest + has_string_table + has_version;
    features.push("resources.resource_info.resource_type_count", resource_type_count);

    // =========================================================================
    // resource_tree_info — 24 features (alphabetical)
    // =========================================================================

    let tree = res.resource_tree.as_ref();

    if tree.is_none() {
        features.push("resources.resource_tree_info.avg_resource_size",        0.0);
        features.push("resources.resource_tree_info.avg_resource_size_log",    0.0);
        features.push("resources.resource_tree_info.data_size_std_ratio",      0.0);
        features.push("resources.resource_tree_info.entries_per_type_avg",     0.0);
        features.push("resources.resource_tree_info.entries_per_type_max",     0.0);
        features.push("resources.resource_tree_info.has_deep_nesting",         0.0);
        features.push("resources.resource_tree_info.max_resource_size",        0.0);
        features.push("resources.resource_tree_info.max_resource_size_log",    0.0);
        features.push("resources.resource_tree_info.max_tree_depth",           0.0);
        features.push("resources.resource_tree_info.min_resource_size",        0.0);
        features.push("resources.resource_tree_info.num_data_entries",         0.0);
        features.push("resources.resource_tree_info.num_directory_entries",    0.0);
        features.push("resources.resource_tree_info.num_known_type_ids",       0.0);
        features.push("resources.resource_tree_info.num_named_type_entries",   0.0);
        features.push("resources.resource_tree_info.num_type_entries",         0.0);
        features.push("resources.resource_tree_info.num_unknown_type_ids",     0.0);
        features.push("resources.resource_tree_info.resource_density",         0.0);
        features.push("resources.resource_tree_info.size_ratio_max_to_total",  0.0);
        features.push("resources.resource_tree_info.total_nodes",              0.0);
        features.push("resources.resource_tree_info.total_resource_size",      0.0);
        features.push("resources.resource_tree_info.total_resource_size_log",  0.0);
        features.push("resources.resource_tree_info.type_name_bins_avg",       0.0);
        features.push("resources.resource_tree_info.type_name_bins_mode",      0.0);
        features.push("resources.resource_tree_info.unknown_type_ratio",       0.0);
        return features;
    }

    let tree = tree.unwrap();

    // Flatten tree starting from root's children (root is just the container shell, excluded)
    let mut all_nodes: Vec<&ResourceNode> = Vec::with_capacity(tree.children.len() * 4);
    for child in &tree.children {
        flatten_tree(child, &mut all_nodes);
    }
    let total_nodes = all_nodes.len();

    // Count data vs directory nodes
    let num_data = all_nodes.iter().filter(|n| n.node_type == "Data").count();
    let num_dir  = total_nodes - num_data;

    // Type-level analysis: root's direct children are the type directories
    let type_entries = &tree.children;
    let num_types = type_entries.len();

    let mut known_count   = 0usize;
    let mut unknown_count = 0usize;
    let mut named_count   = 0usize;
    // Bins computed inline — avoids allocating a Vec<String> for type names
    let mut type_name_bins: Vec<i64> = Vec::with_capacity(num_types);
    let mut type_name_bins_sum = 0_i64;

    for t in type_entries {
        if KNOWN_RESOURCE_TYPE_IDS.contains(&t.id) {
            known_count += 1;
        } else {
            unknown_count += 1;
        }
        if let Some(ref name) = t.name {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                named_count += 1;
                let bin = encoding::murmurhash_str(trimmed, NUM_MURMURHASH_BINS) as i64;
                type_name_bins.push(bin);
                type_name_bins_sum = math::add_i64(type_name_bins_sum, bin);
            }
        }
    }

    // Data size analysis — single pass, no intermediate Vec allocation
    let mut total_size = 0.0_f64;
    let mut max_size   = 0.0_f64;
    let mut min_size   = f64::INFINITY;
    for n in all_nodes.iter().filter(|n| n.node_type == "Data") {
        let s = n.content_size.unwrap_or(0) as f64;
        total_size = math::add_f64(total_size, s);
        if s > max_size { max_size = s; }
        if s < min_size { min_size = s; }
    }
    let (avg_size, min_size) = if num_data > 0 {
        (math::div_f64(total_size, num_data as f64), min_size)
    } else {
        (0.0, 0.0)
    };

    // Depth analysis
    let max_depth = all_nodes.iter().map(|n| n.depth).max().unwrap_or(0);

    // entries_per_type: count data nodes per type subtree
    let entries_per_type: Vec<f64> = type_entries.iter().map(|t| {
        let mut subtree: Vec<&ResourceNode> = Vec::new();
        flatten_tree(t, &mut subtree);
        subtree.iter().filter(|n| n.node_type == "Data").count() as f64
    }).collect();

    // type_name murmurhash bins — bins were computed inline in the loop above
    let (type_name_bins_avg, type_name_bins_mode) = if !type_name_bins.is_empty() {
        // Compute avg — sum was accumulated during iteration
        let avg = math::div_f64(type_name_bins_sum as f64, type_name_bins.len() as f64);
        (avg, stats::mode(&type_name_bins).unwrap_or(0) as f64)
    } else {
        (0.0, 0.0)
    };

    let entries_per_type_avg = if !entries_per_type.is_empty() { stats::avg_f64(&entries_per_type) } else { 0.0 };
    let entries_per_type_max = entries_per_type.iter().cloned().fold(0.0_f64, f64::max);

    features.push("resources.resource_tree_info.avg_resource_size",        avg_size);
    features.push("resources.resource_tree_info.avg_resource_size_log",     math::log_f64(avg_size + 1.0,    10.0));
    features.push("resources.resource_tree_info.data_size_std_ratio",      if avg_size  > 0.0 { math::div_f64(math::subtract_f64(max_size, min_size), avg_size) } else { 0.0 });
    features.push("resources.resource_tree_info.entries_per_type_avg",     entries_per_type_avg);
    features.push("resources.resource_tree_info.entries_per_type_max",     entries_per_type_max);
    features.push("resources.resource_tree_info.has_deep_nesting",         if max_depth > 2 { 1.0 } else { 0.0 });
    features.push("resources.resource_tree_info.max_resource_size",        max_size);
    features.push("resources.resource_tree_info.max_resource_size_log",    math::log_f64(max_size + 1.0,    10.0));
    features.push("resources.resource_tree_info.max_tree_depth",           max_depth as f64);
    features.push("resources.resource_tree_info.min_resource_size",        min_size);
    features.push("resources.resource_tree_info.num_data_entries",         num_data          as f64);
    features.push("resources.resource_tree_info.num_directory_entries",    num_dir           as f64);
    features.push("resources.resource_tree_info.num_known_type_ids",       known_count       as f64);
    features.push("resources.resource_tree_info.num_named_type_entries",   named_count       as f64);
    features.push("resources.resource_tree_info.num_type_entries",         num_types         as f64);
    features.push("resources.resource_tree_info.num_unknown_type_ids",     unknown_count     as f64);
    features.push("resources.resource_tree_info.resource_density",         if total_nodes > 0 { math::div_f64(num_data as f64, total_nodes as f64) } else { 0.0 });
    features.push("resources.resource_tree_info.size_ratio_max_to_total",  if total_size  > 0.0 { math::div_f64(max_size, total_size) } else { 0.0 });
    features.push("resources.resource_tree_info.total_nodes",              total_nodes       as f64);
    features.push("resources.resource_tree_info.total_resource_size",      total_size);
    features.push("resources.resource_tree_info.total_resource_size_log",  math::log_f64(total_size + 1.0, 10.0));
    features.push("resources.resource_tree_info.type_name_bins_avg",       type_name_bins_avg);
    features.push("resources.resource_tree_info.type_name_bins_mode",      type_name_bins_mode);
    features.push("resources.resource_tree_info.unknown_type_ratio",       if num_types > 0 { math::div_f64(unknown_count as f64, num_types as f64) } else { 0.0 });

    features
}
