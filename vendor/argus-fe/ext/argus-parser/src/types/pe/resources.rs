//! Resource information structures

use serde::Serialize;
use std::borrow::Cow;

/// Complete resource information
#[derive(Debug, Serialize, Default)]
pub struct ResourcesInfo {
    /// Whether the binary has a manifest
    pub has_manifest: Option<bool>,
    
    /// Whether the binary has version information
    pub has_version: Option<bool>,
    
    /// Whether the binary has icons
    pub has_icons: Option<bool>,
    
    /// Whether the binary has dialogs
    pub has_dialogs: Option<bool>,
    
    /// Whether the binary has a string table
    pub has_string_table: Option<bool>,
    
    /// Whether the binary has HTML resources
    pub has_html: Option<bool>,
    
    /// Whether the binary has accelerator tables
    pub has_accelerator: Option<bool>,
    
    /// Manifest content as string
    pub manifest: Option<String>,
    
    /// Resource tree structure (includes content data in Data nodes)
    pub resource_tree: Option<ResourceNode>,
}

/// Resource tree node
#[derive(Debug, Serialize, Default)]
pub struct ResourceNode {
    /// Node ID (Type/Name/Language ID depending on depth)
    pub id: u32,
    
    /// Node name (only populated at depth=1 with resource type names)
    pub name: Option<Cow<'static, str>>,
    
    /// Depth in tree (0=Type, 1=Name, 2=Language)
    pub depth: u32,
    
    /// Node type ("Directory" or "Data")
    pub node_type: &'static str,
    
    /// Total size of resource data (only for Data nodes)
    pub content_size: Option<usize>,
    
    /// Child nodes
    pub children: Vec<ResourceNode>,
}
