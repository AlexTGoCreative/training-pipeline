//! PDF actions result types
//!
//! Represents actions attached to outline items (bookmarks) and page annotations.

use serde::Serialize;

/// Information about a single PDF action
#[derive(Debug, Serialize)]
pub struct ActionInfo {
    /// Object ID of the containing annotation or outline item (None if not directly applicable)
    pub object_id: Option<u32>,
    /// Action subtype (e.g. "GoTo", "URI", "Launch", "JavaScript", "Named", "GoToR")
    pub action_subtype: Option<String>,
    /// URI string for URI actions
    pub uri: Option<String>,
    /// File specification for Launch/GoToR actions
    pub file_spec: Option<String>,
    /// JavaScript source for JavaScript actions
    pub javascript: Option<String>,
    /// Named action identifier for Named actions
    pub named_action: Option<String>,
}
