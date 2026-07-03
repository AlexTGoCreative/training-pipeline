//! Shared types for all PDF extractor modules.
//!
//! Centralises the concrete pdf-rs file type, shared-pass outputs and
//! per-object data types so that extractors depend on this module rather
//! than on `pdf_collector` (the orchestrator).
//!

use pdf::file::CachedFile;
use pdf::object::{PlainRef, RcRef, PagesNode};
use pdf::primitive::Primitive;

/// Concrete pdf-rs `File` type used throughout the PDF parse.
///
/// `CachedFile<&[u8]>` = `File<&[u8], ObjectCache, StreamCache, NoLog>`.
/// Both caches are `Arc<SyncCache<PlainRef, …>>`, so compressed object
/// streams (ObjStm, PDF 1.5+) are **decompressed once** and their objects
/// cached for the lifetime of the parse.  Without this, every
/// `resolver.get()` pointing into an ObjStm would re-decompress the same
/// FlateDecode stream from bytes, causing O(N × M) work for N objects
/// spread across M ObjStm containers.
///
/// Produced once by `FileOptions::cached().load(pdf_data)` in
/// `pdf_collector::collect_pdf_info` and shared as `Option<&PdfFile<'_>>`
/// to all extractors.  No extractor should ever call `FileOptions::load()`
/// itself.
pub(super) type PdfFile<'a> = CachedFile<&'a [u8]>;

/// A single leaf node from the PDF page tree, shared between `structure`
/// and `annotations`.
///
/// Built by a single DFS pre-order walk in `pdf_collector`, capped at
/// [`MAX_SHARED_PAGES`].  Using `RcRef<PagesNode>` (rather than `PageRc`)
/// lets the walk use ONE `StorageResolver` for the entire tree — O(nodes)
/// instead of the O(N × depth) cost of calling `File::get_page(n)` N times.
pub(super) type SharedPage = RcRef<PagesNode>;

/// Maximum number of leaf pages collected in the shared DFS pass.
pub(super) const MAX_SHARED_PAGES: usize = 100;

/// A raw object from `File::scan()`: indirect-reference metadata paired
/// with its parsed [`Primitive`] value.
///
/// `File::scan()` tokenises raw PDF body bytes sequentially; it does **not**
/// enter ObjStm containers.  Objects packed inside ObjStm are only reachable
/// via `resolver.get(ref)`, which does hit the cache.
pub(super) type ScannedObject = (PlainRef, Primitive);

/// Pre-filtered output of a single combined `File::scan()` pass.
///
/// `pdf_collector` fills all four buckets in one sequential pass and
/// distributes each to its extractor, eliminating all independent
/// full-file scans.
#[derive(Default)]
pub(super) struct ScanBucket {
    /// `/Type = /Font` dictionaries — consumed by `fonts::extract_fonts`.
    pub font_items:   Vec<ScannedObject>,
    /// `/Subtype = /Image` streams — consumed by `images::extract_images_info`.
    pub image_items:  Vec<ScannedObject>,
    /// Annotation / form-field dicts — consumed by `actions::extract_actions_info`.
    pub action_items: Vec<ScannedObject>,
    /// All streams and dicts — consumed by `objects::extract_objects_info`.
    /// Cloned from the same scan pass (O(1) for streams via Arc, O(dict) for dicts).
    /// Replaces the independent `file.scan()` loop that used to live in `objects.rs`.
    pub object_items: Vec<ScannedObject>,
}
