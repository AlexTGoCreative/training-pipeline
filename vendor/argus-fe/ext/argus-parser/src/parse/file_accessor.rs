//! File Accessor - Unified file access layer
//!
//! Provides memory-mapped file access with strategy-based data retrieval.
use std::cell::RefCell;
use std::sync::OnceLock;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

use crate::utils::budgeted_reader::{
    SliceAggregator, FileSlice, MemoryMappedFile
};
use super::extraction_config::{ExtractionConfig, ParserStrategy, SliceStrategy};
use super::mmap_cache;


/// File accessor - Simple memory-mapped file access with strategy support
///
/// Responsibilities:
/// - Memory map file once (zero-copy, OS handles paging)
/// - Provide byte data according to ByteDataReadStrategy
/// - Provide LIEF path according to LiefReadStrategy
/// - Cache computed resources (slices, temp files)
///
pub struct FileAccessor {
    // Core components (always present)
    file_path: String,
    mmap: MemoryMappedFile,
    file_size: u64,

    // Configuration
    config: ExtractionConfig,

    // Lazy resources (created on demand)
    slices_cache: OnceLock<Vec<FileSlice>>,
    slices_data_cache: OnceLock<Vec<Vec<u8>>>,
    aggregated_cache: OnceLock<Vec<u8>>,
    parser_temp_file: RefCell<Option<NamedTempFile>>,
}

impl FileAccessor {
    /// Create new file accessor with default config
    pub fn new<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        Self::with_config(path, ExtractionConfig::default())
    }

    /// Create with custom configuration
    pub fn with_config<P: AsRef<Path>>(
        path: P,
        config: ExtractionConfig
    ) -> io::Result<Self> {
        let path_str = path.as_ref().to_string_lossy().to_string();
        
        // Try to reuse cached mmap from detection phase
        let mmap = match mmap_cache::take_cached_mmap(path.as_ref()) {
            Some(cached) => cached,
            None => MemoryMappedFile::new(&path)
                .map_err(|e| io::Error::new(
                    io::ErrorKind::Other,
                    format!("Failed to memory-map '{}': {}", path.as_ref().display(), e),
                ))?,
        };
        
        let file_size = mmap.size();

        Ok(Self {
            file_path: path_str,
            mmap,
            file_size,
            config,
            slices_cache: OnceLock::new(),
            slices_data_cache: OnceLock::new(),
            aggregated_cache: OnceLock::new(),
            parser_temp_file: RefCell::new(None),
        })
    }

    /// Create from an in-memory byte buffer (no filesystem I/O).
    pub fn from_bytes(data: Vec<u8>, config: ExtractionConfig) -> Self {
        let file_size = data.len() as u64;
        let mmap = MemoryMappedFile::from_vec(data);
        Self {
            file_path: String::new(),
            mmap,
            file_size,
            config,
            slices_cache: OnceLock::new(),
            slices_data_cache: OnceLock::new(),
            aggregated_cache: OnceLock::new(),
            parser_temp_file: RefCell::new(None),
        }
    }

    /// Get aggregated (concatenated) byte data for order-independent features
    ///
    /// Uses global slice_strategy to determine slicing behavior
    pub fn get_aggregated_data(&self) -> &[u8] {
        match &self.config.slice_strategy {
            SliceStrategy::Full => {
                // Zero-copy: return reference to mmap
                self.mmap.data()
            }
            SliceStrategy::Pattern(_) => {
                // Get or initialize cached aggregated data
                // OnceLock ensures thread-safe single initialization
                self.aggregated_cache.get_or_init(|| {
                    let slices = self.get_slices();
                    let capacity = FileSlice::total_size(slices);
                    let mut aggregator = SliceAggregator::with_capacity(capacity);
                    let _ = aggregator.add_slices(&self.mmap, &slices);
                    aggregator.into_vec()
                }).as_slice()
            }
        }
    }

    /// Get separate slices for spatial-aware features
    ///
    /// Uses global slice_strategy to determine slicing behavior
    pub fn get_slices_data(&self) -> &[Vec<u8>] {
        match &self.config.slice_strategy {
            SliceStrategy::Full => {
                // Return full file as single slice
                self.slices_data_cache.get_or_init(|| {
                    vec![self.mmap.data().to_vec()]
                }).as_slice()
            }
            SliceStrategy::Pattern(_) => {
                // Get or initialize cached separate slices
                self.slices_data_cache.get_or_init(|| {
                    let slices = self.get_slices();
                    let mut result = Vec::with_capacity(slices.len());
                    
                    for slice in slices {
                        if let Ok(data) = self.mmap.read_slice(slice) {
                            result.push(data);
                        }
                    }
                    
                    result
                }).as_slice()
            }
        }
    }

    /// Get path for structure parsing according to ParserStrategy
    ///
    /// - DirectFile: Returns original file path (parser mmaps entire file)
    /// - TempBuffer: Returns temp file path with specified buffer size (cached)
    ///
    pub fn get_parser_path(&self) -> io::Result<PathBuf> {
        match self.config.parser_strategy {
            ParserStrategy::DirectFile => {
                Ok(PathBuf::from(&self.file_path))
            }
            ParserStrategy::TempBuffer { size } => {
                let mut temp_cache = self.parser_temp_file.borrow_mut();

                if temp_cache.is_none() {
                    // First access: create temp file with specified buffer size
                    let buffer_size = size.min(self.file_size as usize);
                    let slice = FileSlice::new(0, buffer_size, "parser_buffer");
                    let buffer = self.mmap.read_slice(&slice)?;

                    let mut temp_file = NamedTempFile::with_prefix("parser_temp_")?;
                    temp_file.write_all(&buffer)?;
                    temp_file.flush()?;

                    *temp_cache = Some(temp_file);
                }

                Ok(temp_cache.as_ref()
                    .expect("Temp file should be cached")
                    .path()
                    .to_path_buf())
            }
        }
    }

    /// Get calculated slices (internal, cached)
    fn get_slices(&self) -> &[FileSlice] {
        self.slices_cache.get_or_init(|| {
            match &self.config.slice_strategy {
                SliceStrategy::Pattern(pattern) => {
                    // Use custom SlicePattern from global config (sizes already in bytes)
                    SliceAggregator::calculate_slices(self.file_size, pattern)
                }
                SliceStrategy::Full => {
                    // Should never reach here - Full returns direct mmap reference
                    // Return empty vec as fallback
                    vec![]
                }
            }
        })
    }

    /// Get original file path
    pub fn file_path(&self) -> &str {
        &self.file_path
    }

    /// Get file size in bytes
    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    /// Get config reference
    pub fn config(&self) -> &ExtractionConfig {
        &self.config
    }

    /// Get memory-mapped file reference (advanced use)
    pub fn mmap(&self) -> &MemoryMappedFile {
        &self.mmap
    }
}
