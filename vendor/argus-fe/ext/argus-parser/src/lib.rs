pub mod diagnostics {
    pub mod logging;
    pub mod profiling;
}

// Backward-compatible re-export so `crate::logging` still works
pub use diagnostics::logging;

// Parse module declarations
pub mod parse {
    pub mod parser;
    pub mod errors;
    pub mod extraction_config;
    pub mod file_accessor;
    pub mod mmap_cache;
    pub mod init;
    pub mod byte_features {
        pub mod byte_histogram;
        pub mod byte_entropy_histogram;
    }
    pub mod formats {
        pub mod common;
        pub mod pe {
            pub mod pe_collector;
            pub mod anomalies;
            pub mod raw {
                pub mod primitives;
                pub mod dos_header;
                pub mod file_header;
                pub mod optional_header;
                pub mod sections;
                pub mod rva;
                pub mod imports;
                pub mod exports;
                pub mod delay_imports;
                pub mod aggregator;
            }
            pub mod signatures;
            pub mod dos_header;
            pub mod header;
            pub mod optional_header;
            pub mod data_directories;
            pub mod sections;
            pub mod imports;
            pub mod delay_imports;
            pub mod tls;
            pub mod relocations;
            pub mod exports;
            pub mod debug;
            pub mod rich_header;
            pub mod load_configuration;
            pub mod resources;
            pub mod exceptions;
            pub mod symbols;
            pub mod overlay;
        }

        pub mod pdf {
            pub mod shared;
            pub mod pdf_collector;
            pub mod document;
            pub mod xref;
            pub mod structure;
            pub mod annotations;
            pub mod actions;
            pub mod trailer;
            pub mod fonts;
            pub mod images;
            pub mod metadata;
            pub mod objects;
            pub mod hyperlinks;
        }
    }
    #[cfg(feature = "fta")]
    pub mod fta {
        pub mod init;
        pub mod builder;
        pub mod detection;
        pub mod setup;

        // Re-export public functions
        pub use init::{
            init_fta, deinit_fta, process_fta, get_engine_properties_fta,
            is_fta_initialised,
            FtaError,
        };
        pub use builder::{build_init_json, build_process_json};
        pub use detection::{detect_file_type_fta, normalise_fta_type_id};
        pub use setup::{FtaSetupError};
    }
}

pub mod types {
    pub mod general {
        pub mod common;
        pub mod byte_features;
        pub mod embedded_objects;
    }

    pub mod pe {
        pub mod pe_result;
        pub mod signatures;
        pub mod dos_header;
        pub mod header;
        pub mod optional_header;
        pub mod data_directories;
        pub mod sections;
        pub mod imports;
        pub mod delay_imports;
        pub mod tls;
        pub mod relocations;
        pub mod exports;
        pub mod debug;
        pub mod rich_header;
        pub mod load_configuration;
        pub mod resources;
        pub mod exceptions;
        pub mod symbols;
        pub mod overlay;

        // Re-export for easier access
        pub use pe_result::FileInfoPE;
    }

    pub mod pdf {
        pub mod pdf_result;
        pub mod document;
        pub mod xref;
        pub mod structure;
        pub mod annotation;
        pub mod actions;
        pub mod trailer;
        pub mod fonts;
        pub mod images;
        pub mod metadata;
        pub mod objects;

        // Re-export for easier access
        pub use pdf_result::FileInfoPDF;
    }
}

pub mod toolkit {
    pub mod encoding;
    pub mod math;
    pub mod sequence;
    pub mod stats;
}

pub mod detector {
    pub mod detect;
    pub mod pe;
    pub mod pdf;

    // Re-export public API
    pub use detect::{detect, DetectedFileType};
    pub use pe::{PEDetectionResult, PESubtype};
    pub use pdf::PDFDetectionResult;
}

//utilities module
pub mod utils {
    pub mod general;
    pub mod hyperlink_extractor;
    pub mod shannon_entropy;

    // Budgeted reader components
    pub mod budgeted_reader {
        pub mod constants;
        pub mod budget;
        pub mod file_slice;
        pub mod mmap_file;

        // Re-export for easier access
        pub use constants::*;
        pub use budget::SlicePattern;
        pub use file_slice::{FileSlice, SliceAggregator};
        pub use mmap_file::MemoryMappedFile;
    }
}

// ============================================================================
// PUBLIC API - For use as a Rust crate
// ============================================================================

// Re-export main parsing types and functions
pub use parse::parser::{FileType, ParseResult, ParsedData, parse, parse_from_bytes};
pub use parse::parser::detect_file_type;
pub use parse::init::{init_parser, deinit_parser};
pub use parse::errors::{ParserError, ErrorCollector, BinaryComponent, collect_binary, collect_component_part};

// Re-export FTA engine integration (only when `fta` feature is enabled)
#[cfg(feature = "fta")]
pub use parse::fta::{
    init_fta, deinit_fta, process_fta, get_engine_properties_fta,
    build_init_json, build_process_json,
    is_fta_initialised, detect_file_type_fta, normalise_fta_type_id,
    FtaError, FtaSetupError,
};
pub use parse::file_accessor::FileAccessor;
pub use diagnostics::profiling::{ProfilingData, ComponentTiming};

// Re-export logging types
pub use diagnostics::logging::{Logger, LogLevel, LogCallbackFn};

// Re-export extraction config (public module for direct access to types)
pub mod extraction_config {
    pub use crate::parse::extraction_config::{
        ExtractionConfig, FeatureSet, ParserStrategy, ByteDataReadStrategy,
    };
}

// Re-export common types
pub use types::general::common::{CommonData, Error, Warning};

// Re-export budgeted reader components
pub use utils::budgeted_reader::{SlicePattern, FileSlice, SliceAggregator, MemoryMappedFile};

// Re-export hyperlink extractor
pub use utils::hyperlink_extractor::{ExtractedHyperlink, extract_hyperlinks};

// Re-export embedded objects types
pub use types::general::embedded_objects::{EmbeddedObjects, Hyperlink as EmbeddedHyperlink};

// Re-export PE types for direct access
pub use types::pe::{
    FileInfoPE,
    pe_result::PEData,
    dos_header::DosHeaderInfo,
    header::HeaderInfo,
    optional_header::OptionalHeaderInfo,
    data_directories::DataDirectoryInfo,
    sections::SectionInfo,
    imports::{ImportInfo, ImportEntryInfo},
    delay_imports::{DelayImportInfo, DelayImportEntryInfo},
    tls::TLSInfo,
    relocations::{RelocationInfo, RelocationEntryInfo},
    exports::{ExportInfo, ExportEntryInfo},
    debug::DebugInfo,
    rich_header::{RichHeaderInfo, RichHeaderEntry},
    load_configuration::LoadConfigurationInfo,
    exceptions::{ExceptionInfo, UnwindInfo},
    signatures::SignatureInfo,
    resources::ResourcesInfo,
    symbols::SymbolInfo,
    overlay::OverlayInfo,
};

// Re-export PDF types for direct access
pub use types::pdf::{
    FileInfoPDF,
    pdf_result::PDFData,
    xref::XrefInfo,
    trailer::{TrailerInfo, TrailerRef},
    fonts::{FontInfo as PdfFontInfo, FontDescriptorInfo as PdfFontDescriptorInfo},
    images::ImageInfo,
};
