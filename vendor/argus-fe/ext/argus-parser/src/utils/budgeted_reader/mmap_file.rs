//! Memory-Mapped File Access
//!
//! This module provides zero-copy file access using OS-level memory mapping.
//!

use memmap2::Mmap;
use std::fs::File;
use std::io;
use std::path::Path;

use super::file_slice::FileSlice;

/// Internal storage: either a real mmap or an owned byte buffer.
enum MmapStorage {
    /// File-backed memory-mapped region.
    Mapped { _file: File, mmap: Mmap },
    /// In-memory buffer (no filesystem backing).
    InMemory { data: Vec<u8> },
}

/// Memory-mapped file for zero-copy access
///
/// This struct maps a file into the process's address space, allowing
/// direct access to file contents without loading everything into RAM.
/// It can also wrap an owned byte buffer for in-memory operation.
///
pub struct MemoryMappedFile {
    storage: MmapStorage,
    size: u64,
}

impl MemoryMappedFile {
    /// Open a file for memory-mapped reading
    pub fn new<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        
        // We own the file handle and won't modify the file
        let mmap = unsafe { Mmap::map(&file)? };
        
        Ok(Self {
            storage: MmapStorage::Mapped { _file: file, mmap },
            size,
        })
    }

    /// Create from an owned byte buffer (no filesystem I/O).
    pub fn from_vec(data: Vec<u8>) -> Self {
        let size = data.len() as u64;
        Self {
            storage: MmapStorage::InMemory { data },
            size,
        }
    }
    
    /// Get file size in bytes
    pub fn size(&self) -> u64 {
        self.size
    }
    
    /// Check if file is valid (successfully mapped)
    pub fn is_valid(&self) -> bool {
        self.size > 0 && self.data().len() > 0
    }
    
    /// Get raw pointer to mapped data (for advanced use)
    pub fn data(&self) -> &[u8] {
        match &self.storage {
            MmapStorage::Mapped { mmap, .. } => mmap,
            MmapStorage::InMemory { data } => data,
        }
    }
    
    /// Read a slice from the file (copies data into Vec)
    pub fn read_slice(&self, slice: &FileSlice) -> io::Result<Vec<u8>> {
        if slice.offset >= self.size {
            return Ok(Vec::new());
        }
        
        let actual_length = (slice.length as u64)
            .min(self.size - slice.offset) as usize;
        
        if actual_length == 0 {
            return Ok(Vec::new());
        }
        
        let start = slice.offset as usize;
        let end = start + actual_length;
        
        Ok(self.data()[start..end].to_vec())
    }
    
    /// Get a zero-copy view of a slice
    /// This returns a borrowed slice directly from the mmap region.
    pub fn get_slice_view(&self, slice: &FileSlice) -> &[u8] {
        if slice.offset >= self.size {
            return &[];
        }
        
        let actual_length = (slice.length as u64)
            .min(self.size - slice.offset) as usize;
        
        if actual_length == 0 {
            return &[];
        }
        
        let start = slice.offset as usize;
        let end = start + actual_length;
        
        &self.data()[start..end]
    }
}

