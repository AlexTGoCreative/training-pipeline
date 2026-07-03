//! File Slicing and Aggregation
//!
//! This module defines file slices (chunks of a file) and provides
//! logic for calculating optimal slices and aggregating them.

use std::io;
use super::budget::SlicePattern;
use super::mmap_file::MemoryMappedFile;

/// A file slice (chunk) to read from the file
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSlice {
    /// Starting byte offset in the file
    pub offset: u64,
    
    /// Number of bytes to read
    pub length: usize,
    
    /// Human-readable label for debugging
    pub label: String,
}

impl FileSlice {
    pub fn new(offset: u64, length: usize, label: impl Into<String>) -> Self {
        Self {
            offset,
            length,
            label: label.into(),
        }
    }
    
    /// Calculate total size of multiple slices
    pub fn total_size(slices: &[FileSlice]) -> usize {
        slices.iter().map(|s| s.length).sum()
    }
}

/// Slice aggregator - Calculates and manages file slices
/// 
/// Uses single buffer allocation for efficiency (no fragmentation)
pub struct SliceAggregator {
    buffer: Vec<u8>,
    total_size: usize,
}

impl SliceAggregator {
    /// Create a new slice aggregator
    pub fn new() -> Self {
        Self {
            buffer: Vec::new(),
            total_size: 0,
        }
    }
    
    /// Create with pre-allocated capacity
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buffer: Vec::with_capacity(capacity),
            total_size: 0,
        }
    }
    
    /// Calculate slices using a configurable SlicePattern
    ///
    /// ## Algorithm
    /// 1. Fit middle slices into available space (remove from back or scale if needed)
    /// 2. **Layout**: [START] gap [M1] gap [M2] ... gap [Mn] gap [END]
    ///
    /// ## Example
    /// File: 80MB, Pattern: [2MB, 1MB, 1MB, 1MB, 2MB]
    /// - Start: 2MB from offset 0
    /// - Middle section: 80MB - 2MB - 2MB = 76MB
    /// - Middle slices: 1MB + 1MB + 1MB = 3MB (fits!)
    /// - Remaining: 76MB - 3MB = 73MB
    /// - Gap: 73MB / 4 = 18.25MB
    /// - Layout: [2MB] 18.25MB [1MB] 18.25MB [1MB] 18.25MB [1MB] 18.25MB [2MB]
    ///
    pub fn calculate_slices(file_size: u64, pattern: &SlicePattern) -> Vec<FileSlice> {
        // Calculate middle section boundaries
        let start_size = pattern.start_size.min(file_size as usize);
        let end_size = pattern.end_size.min((file_size - start_size as u64) as usize);
        let middle_start = start_size as u64;
        let middle_end = file_size.saturating_sub(end_size as u64);
        let middle_section_size = middle_end.saturating_sub(middle_start);
        
        // Fit middle slices (Phase 2)
        let (fitted_middle_sizes, gap_size) = pattern.fit_middle_slices(middle_section_size);
        
        // Build slices
        let mut slices = Vec::with_capacity(2 + fitted_middle_sizes.len());
        
        // 1. Start slice
        if start_size > 0 {
            slices.push(FileSlice::new(0, start_size, "start"));
        }
        
        // 2. Middle slices with gaps
        let mut current_offset = middle_start + gap_size;
        for (i, &size) in fitted_middle_sizes.iter().enumerate() {
            if current_offset + size as u64 <= middle_end {
                slices.push(FileSlice::new(
                    current_offset,
                    size,
                    format!("middle_{}", i + 1),
                ));
                current_offset += size as u64 + gap_size;
            }
        }
        
        // 3. End slice
        if end_size > 0 {
            let end_start = file_size - end_size as u64;
            slices.push(FileSlice::new(end_start, end_size, "end"));
        }
        
        slices
    }
    
    /// Add a slice to the aggregator (single buffer approach)
    pub fn add_slice(&mut self, file: &MemoryMappedFile, slice: &FileSlice) -> io::Result<()> {
        let view = file.get_slice_view(slice);
        if !view.is_empty() {
            self.buffer.extend_from_slice(view);
            self.total_size += view.len();
        }
        Ok(())
    }
    
    /// Add multiple slices to the aggregator
    pub fn add_slices(&mut self, file: &MemoryMappedFile, slices: &[FileSlice]) -> io::Result<()> {
        for slice in slices {
            self.add_slice(file, slice)?;
        }
        Ok(())
    }
    
    /// Get all slice data as a single buffer (zero-copy reference)
    pub fn get_aggregated_data(&self) -> &[u8] {
        &self.buffer
    }
    
    /// Get all slice data as owned Vec (clones the buffer)
    pub fn into_vec(self) -> Vec<u8> {
        self.buffer
    }
    
    /// Total bytes across all slices
    pub fn total_size(&self) -> usize {
        self.total_size
    }
    
    /// Check if aggregator is empty
    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }
    
    /// Clear all slices
    pub fn clear(&mut self) {
        self.buffer.clear();
        self.total_size = 0;
    }
}

impl Default for SliceAggregator {
    fn default() -> Self {
        Self::new()
    }
}
