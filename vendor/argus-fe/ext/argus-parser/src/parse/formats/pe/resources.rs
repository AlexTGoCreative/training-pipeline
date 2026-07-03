//! Resource extraction from PE binaries

use lief::pe::Binary as PEBinary;
use lief::pe::resources::{Node, NodeBase};
use crate::types::pe::resources::*;
use std::borrow::Cow;
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Extract all resource information from the PE binary
pub fn extract_resources(pe: &PEBinary, error_collector: &mut ErrorCollector) -> ResourcesInfo {
    let mut resources = ResourcesInfo::default();
    
    // NOTE: Commented out due to LIEF bug on Linux where manager.types() causes segfault
    // Try to get resource manager
    // if let Some(manager) = pe.resources_manager() {
    //     // Get list of resource types present with panic protection (LIEF bug workaround)
    //     if let Ok(types) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    //         manager.types()
    //     })) {
    //         // Set presence flags for each resource type
    //         resources.has_manifest = Some(types.contains(&Types::MANIFEST));
    //         resources.has_version = Some(types.contains(&Types::VERSION));
    //         resources.has_icons = Some(types.contains(&Types::ICON) || types.contains(&Types::GROUP_ICON));
    //         resources.has_dialogs = Some(types.contains(&Types::DIALOG));
    //         resources.has_string_table = Some(types.contains(&Types::STRING));
    //         resources.has_html = Some(types.contains(&Types::HTML));
    //         resources.has_accelerator = Some(types.contains(&Types::ACCELERATOR));
    //         
    //         // Extract manifest with panic protection (LIEF bug workaround)
    //         if types.contains(&Types::MANIFEST) {
    //             if let Ok(manifest_str) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    //                 manager.manifest()
    //             })) {
    //                 if !manifest_str.is_empty() {
    //                     resources.manifest = Some(manifest_str);
    //                 }
    //             }
    //         }
    //     }
    // }
    
    // Extract resource tree structure with content data
    let resources_result = collect_component_part(BinaryComponent::PEResources, error_collector, || pe.resources());
    if let Some(root_node) = resources_result {
        resources.resource_tree = Some(extract_resource_node(&root_node));
    }
    
    resources
}

/// Map resource type ID to human-readable name
fn get_resource_type_name(id: u32) -> Option<&'static str> {
    match id {
        1 => Some("CURSOR"),
        2 => Some("BITMAP"),
        3 => Some("ICON"),
        4 => Some("MENU"),
        5 => Some("DIALOG"),
        6 => Some("STRING"),
        7 => Some("FONTDIR"),
        8 => Some("FONT"),
        9 => Some("ACCELERATOR"),
        10 => Some("RCDATA"),
        11 => Some("MESSAGETABLE"),
        12 => Some("GROUP_CURSOR"),
        14 => Some("GROUP_ICON"),
        16 => Some("VERSION"),
        17 => Some("DLGINCLUDE"),
        19 => Some("PLUGPLAY"),
        20 => Some("VXD"),
        21 => Some("ANICURSOR"),
        22 => Some("ANIICON"),
        23 => Some("HTML"),
        24 => Some("MANIFEST"),
        _ => None,
    }
}

/// Recursively extract resource tree node information
fn extract_resource_node(node: &Node) -> ResourceNode {
    let depth = node.depth();
    let id = node.id();
    
    // Only populate name at depth=1 with resource type name
    let node_name = get_resource_type_name(id)
        .map(Cow::Borrowed)
        .or_else(|| node.name().map(Cow::Owned))
        .filter(|_| depth == 1);
    
    let content_size = if let Node::Data(data) = node {
        // Extract content data with panic protection
        let content_data = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            data.content()
        })).ok();

        content_data.map(|content| content.len())
    } else {
        None
    };

    ResourceNode {
        id,
        name: node_name,
        depth,
        node_type: match node {
            Node::Directory(_) => "Directory",
            Node::Data(_) => "Data",
        },
        content_size,
        children: node.children()
            .map(|child| extract_resource_node(&child))
            .collect(),
    }
}
