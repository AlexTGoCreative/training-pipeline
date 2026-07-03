use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryComponent {
    // PE components
    PEDosHeader,
    PERichHeader,
    PEHeader,
    OptionalHeader,
    Sections,
    Imports,
    Exports,
    Resources,
    Relocations,
    Tls,
    Debug,
    Exceptions,
    LoadConfiguration,
    DelayImports,
    Symbols,
    Signatures,
    DataDirectories,
    Overlay,
    MachOHeader,

    PEOptionalHeader,
    PESections,
    PEImports,
    PEExports,
    PEResources,
    PERelocations,
    PETls,
    PEDebug,
    PEExceptions,
    PELoadConfiguration,
    PEDelayImports,
    PESymbols,
    PESignatures,
    PEDataDirectories,
    PEOverlay,

    // ELF components
    ELFHeader,
    ELFSysvHash,
    ELFGnuHash,
    ELFSections,
    ELFSymbols,
    ELFSegments,
    ELFDynamicEntries,
    ELFNotes,
    ELFRelocations,
    ELFFunctions,

    // PDF components
    PDFXref,
    PDFActions,
    PDFTrailer,
    PDFFonts,
    PDFImages,
    PDFDocument,
    PDFMetadata,
    PDFStructure,
    PDFObjects,
    PDFAnnotations,

    // Image components
    ImageEmbeddedSignatures,
    ImageDimensions,
    ImageMetadata,
    ImageSteganography,
    ImageChunks,
    ImageMarkers,
    ImageBlocks,
    ImageExif,
    ImageIccProfile,

    // OLE components
    OleHeader,
    OleDirectory,
    OleMetadata,
    OleEncryption,
    OleSectors,
    OleKnownStreams,
    OleAnomalies,
}

impl std::fmt::Display for BinaryComponent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

// Define ParserError with variants
#[derive(Debug, Error, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ParserError {
    #[error("IO error: {message}")]
    IoError {
        message: String,
        traceback: Option<String>,
    },

    #[error("Parsing failed: {message}")]
    ParsingFailed {
        message: String,
        traceback: Option<String>,
    },

    #[error("LIEF panic in {component}: {message}")]
    ComponentPanic {
        component: BinaryComponent,
        message: String,
        traceback: Option<String>,
    },

}

// Allow conversion from std::io::Error to ParserError (fatal errors)
impl From<std::io::Error> for ParserError {
    fn from(err: std::io::Error) -> Self {
        ParserError::IoError {
            message: err.to_string(),
            traceback: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ParserWarning {
    pub message: String,
    pub source: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct ErrorCollector {
    errors: Vec<ParserError>,
    warnings: Vec<ParserWarning>,
}

impl ErrorCollector {
    pub fn new() -> Self {
        Self {
            errors: Vec::with_capacity(8),
            warnings: Vec::with_capacity(4),
        }
    }

    /// Add an error to the collector
    pub fn add(&mut self, error: ParserError) {
        self.errors.push(error);
    }

    /// Add a ParsingFailed error (for file-level parse failures)
    pub fn add_parsing_failed(&mut self, message: String, traceback: Option<String>) {
        self.add(ParserError::ParsingFailed {
            message,
            traceback,
        });
    }

    /// Add a LIEF panic error
    pub fn add_component_panic(&mut self, component: BinaryComponent, message: String, traceback: Option<String>) {
        self.add(ParserError::ComponentPanic {
            component,
            message,
            traceback,
        });
    }

    /// Add a warning (does not affect parse_success)
    pub fn add_warning(&mut self, message: String, source: Option<String>) {
        self.warnings.push(ParserWarning { message, source });
    }

    /// Get all collected warnings
    pub fn warnings(&self) -> &[ParserWarning] {
        &self.warnings
    }

    /// Get the number of warnings
    pub fn warnings_count(&self) -> usize {
        self.warnings.len()
    }

    /// Get all collected errors
    pub fn errors(&self) -> &[ParserError] {
        &self.errors
    }

    /// Check if there are any errors
    pub fn has_errors(&self) -> bool {
        !self.errors.is_empty()
    }

    /// Get the number of errors
    pub fn count(&self) -> usize {
        self.errors.len()
    }
}

/// Helpers for binary parsing
/// Safely call a binary parse and collect errors if it fails
/// Returns Some(T) on success, None on failure (with ParsingFailed logged to collector)
#[track_caller]
pub fn collect_binary<T, F>(
    file_type: &str,
    collector: &mut ErrorCollector,
    f: F,
) -> Option<T>
where
    F: FnOnce() -> Option<T>,
{
    let location = std::panic::Location::caller();
    let traceback = format!("{}:{}", location.file(), location.line());

    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Some(result)) => Some(result),
        Ok(None) => {
            collector.add_parsing_failed(
                format!("Failed to parse {file_type} binary"),
                Some(traceback)
            );
            None
        }
        Err(_) => {
            collector.add_parsing_failed(
                format!("{file_type} parser panicked"),
                Some(traceback)
            );
            None
        }
    }
}

/// Safely call a component function and collect errors if it panics
/// Returns Some(T) on success, None if component is missing or on panic (panic logged to collector)
#[track_caller]
pub fn collect_component_part<T, F>(
    component: BinaryComponent,
    collector: &mut ErrorCollector,
    f: F,
) -> Option<T>
where
    F: FnOnce() -> Option<T>,
{
    let location = std::panic::Location::caller();
    let traceback = format!("{}:{}", location.file(), location.line());

    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(result) => result, // Pass through Some(T) or None (component missing is not an error)
        Err(_) => {
            collector.add_component_panic(
                component,
                "LIEF operation panicked".to_string(),
                Some(traceback)
            );
            None
        }
    }
}
