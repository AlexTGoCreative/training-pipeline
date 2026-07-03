//! Argus Feature Engineering Library
//!
//! This library provides feature extraction capabilities for file analysis,
//! transforming parsed file data into feature vectors suitable for ML models
//! like XGBoost for malware classification.
//!
//! Supported file types: PE (Windows Portable Executable), PDF.

// Module declarations (following parser convention - all in lib.rs)
pub mod extractor;
pub mod c_api;

pub mod diagnostics {
    pub mod logging;
    pub mod profiling;
}

pub mod engineering {
    pub mod byte_features;
    pub mod model_selection;

    pub mod pe {
        pub mod data_directory;
        pub mod debug;
        pub mod general;
        pub mod delay_imports;
        pub mod dos_header;
        pub mod exceptions;
        pub mod exports;
        pub mod header;
        pub mod imports;
        pub mod load_configuration;
        pub mod optional_header;
        pub mod overlay;
        pub mod relocations;
        pub mod resources;
        pub mod rich_header;
        pub mod sections;
        pub mod signatures;
        pub mod symbols;
        pub mod tls;

        // New parser-derived features appended after the model-required prefix.
        pub mod anomalies;
        pub mod header_flags;
        pub mod dll_char_flags;
        pub mod section_topn;
        pub mod rich_header_ext;
        pub mod import_categories_ext;
    }

    pub mod pdf {
        pub mod action_content;
        pub mod actions;
        pub mod annotation_geometry;
        pub mod annotations;
        pub mod byte_features;
        pub mod cross_domain;
        pub mod document;
        pub mod font_descriptor;
        pub mod fonts;
        pub mod image_deep;
        pub mod images;
        pub mod metadata;
        pub mod metadata_consistency;
        pub mod object;
        pub mod object_relations;
        pub mod page_geometry;
        pub mod page_resources;
        pub mod pdf_feature;
        pub mod structure;
        pub mod trailer;
        pub mod utils;
        pub mod xref;
        pub mod xref_relations;

        // New parser-derived features appended after the model-required prefix.
        pub mod hyperlinks;
        pub mod js_actions;
        pub mod filter_flags_ext;
        pub mod object_type_histogram;
        pub mod action_richness;
        pub mod page_resource_stats;
    }
}

// ============================================================================
// PUBLIC API
// ============================================================================

// Re-export main types and functions
pub use extractor::{
    FeatureVector, extract_features, extract_for_file,
};
pub use diagnostics::logging::{Logger, LogLevel, LogCallbackFn, set_log_callback, set_log_file, close_log_file};
pub use diagnostics::profiling::{ProfilingData, ComponentTiming};
