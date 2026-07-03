//! Thread-local memory-mapped file cache
//!
//! Provides a simple cache for reusing memory-mapped files between
//! detection and parsing phases within the same thread.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use crate::utils::budgeted_reader::MemoryMappedFile;

thread_local! {
    /// Thread-local cache for reusing memory-mapped files between detection and parsing.
    /// Each thread has its own cache, no synchronization needed.
    static MMAP_CACHE: RefCell<Option<(PathBuf, MemoryMappedFile)>> = RefCell::new(None);
}

/// Store a memory-mapped file for later reuse in the current thread`
pub fn cache_mmap(path: PathBuf, mmap: MemoryMappedFile) {
    MMAP_CACHE.with(|cache| {
        *cache.borrow_mut() = Some((path, mmap));
    });
}

/// Retrieve cached memory-mapped file if path matches, otherwise return None
///
/// Cache is cleared after retrieval (single-use).
/// Returns `None` if cache is empty or path doesn't match.
pub fn take_cached_mmap(path: &Path) -> Option<MemoryMappedFile> {
    MMAP_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if let Some((cached_path, mmap)) = cache.take() {
            if cached_path == path {
                return Some(mmap);
            }
            // Path mismatch - discard the cached mmap
        }
        None
    })
}
