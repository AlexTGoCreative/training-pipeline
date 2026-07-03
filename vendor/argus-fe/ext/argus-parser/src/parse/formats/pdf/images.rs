//! PDF image extractor.
//!
//! Uses `File::scan()` to do a **single linear pass** over the raw file bytes,
//! identifies every stream whose `/Subtype` is `Image`, and converts each one
//! in-place into an [`ImageInfo`] without a second file read.
//!
//! # Why scan instead of page-tree traversal
//! The naive approach — `file.pages()` → `page.resources().xobjects` — calls
//! `get_page(n)` once per page.  Each call creates a fresh `StorageResolver`
//! and traverses the page B-tree from the root, costing O(pages × tree_depth)
//! resolver lookups just to build the work list.  For a 781-page PDF that is
//! ~2 000–3 000 random-access lookups before a single image is extracted.
//!
//! `File::scan()` reads the file body sequentially in one pass, which is both
//! O(objects) instead of O(pages × depth) **and** cache-friendly.  It also
//! finds images embedded inside Form XObjects or other nested structures
//! automatically, with no extra recursion logic required.
//!
//! # No extra parse
//! Receives the shared `PdfFile` from `pdf_collector` — never calls
//! `FileOptions::load()` itself.
//!
//! # Deduplication
//! A `HashSet` of seen object IDs prevents reporting the same image XObject
//! twice.  In incrementally-updated PDFs the same object number can appear at
//! multiple byte offsets; the first occurrence (earliest in the file) wins.
//!
//! # Limit
//! At most `MAX_IMAGES` entries are extracted.  When the limit is hit a warning
//! is recorded in `error_collector` and extraction stops.

use std::collections::HashSet;

use pdf::enc::StreamFilter;
use pdf::object::{ColorSpace, ImageXObject};
use pdf::primitive::Primitive;

use crate::types::pdf::images::ImageInfo;
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};
use super::shared::{PdfFile, ScannedObject};

/// Hard cap on the number of images extracted.
const MAX_IMAGES: usize = 200;

/// Extract metadata for every image XObject in the PDF.
///
/// Returns an empty `Vec` when `file` is `None` (upstream parse failed) or
/// when the PDF contains no image resources.
pub fn extract_images_info(
    file: Option<&PdfFile<'_>>,
    image_items: Vec<ScannedObject>,
    error_collector: &mut ErrorCollector,
) -> Vec<ImageInfo> {
    let Some(file_ref) = file else {
        return Vec::new();
    };
    let (images, truncated) = collect_component_part(BinaryComponent::PDFImages, error_collector, || {
        Some(extract_images_impl(file_ref, image_items))
    })
    .unwrap_or_default();

    if truncated {
        error_collector.add_warning(
            format!(
                "PDF contains more than {MAX_IMAGES} image XObjects; extraction stopped at the limit"
            ),
            None,
        );
    }

    images
}

/// Core implementation.
///
/// Returns `(images, truncated)` where `truncated` is `true` when `MAX_IMAGES`
/// was reached before all objects were scanned.
///
/// Performs a **single sequential scan** of the raw file bytes via
/// `File::scan()`.  For each object:
///   1. Skip non-streams immediately (integers, dicts, arrays, etc.).
///   2. Check the stream's `/Subtype` dict entry against `"Image"` — one map
///      lookup, no allocation.
///   3. Convert the already-in-memory `PdfStream` directly into an
///      `ImageXObject` via `ImageXObject::from_primitive` — no second file
///      read, the stream dict is already parsed.
///
/// The `seen` HashSet deduplicates by object ID.  In incrementally-updated
/// PDFs, the same object ID can appear at multiple byte offsets; the first
/// (earliest) occurrence is used.
fn extract_images_impl(file: &PdfFile<'_>, image_items: Vec<ScannedObject>) -> (Vec<ImageInfo>, bool) {
    let mut images: Vec<ImageInfo> = Vec::with_capacity(8);
    let mut seen: HashSet<u32> = HashSet::with_capacity(8);
    let mut truncated = false;

    // Single resolver for indirect-reference lookups inside each ImageXObject
    // (e.g. resolving ColorSpace or SMask references embedded in the image dict).
    let resolver = file.resolver();

    // `image_items` is pre-filtered to `/Subtype = /Image` streams by the
    // combined scan in `pdf_collector` — no full-file scan here.
    for (plain_ref, primitive) in image_items.into_iter() {
        let stream = match primitive {
            Primitive::Stream(s) => s,
            _ => continue, // defensive: image_items contains only streams
        };

        if images.len() >= MAX_IMAGES {
            truncated = true;
            break;
        }

        let obj_id = plain_ref.id as u32;
        // Insert returns false for duplicate IDs — skip already-seen objects.
        if !seen.insert(obj_id) {
            continue;
        }

        // Convert the already-parsed PdfStream into a typed ImageXObject.
        // Because the stream dict is already in memory (from the scan pass),
        // this only allocates the ImageDict struct fields — no file I/O.
        // Indirect refs inside the dict (SMask, ColorSpace) are resolved
        // lazily on access via the shared resolver.
        let img = match ImageXObject::from_stream(stream, &resolver) {
            Ok(img) => img,
            Err(_) => continue,
        };

        images.push(ImageInfo {
            width:  Some(img.width),
            height: Some(img.height),

            // bits_per_component is Option<i32> in pdf-rs. Valid values are
            // 1, 2, 4, 8, 16 — all strictly positive. Guard with b > 0 so
            // a corrupt/negative value produces None instead of wrapping to
            // u32::MAX (e.g. -1i32 as u32 = 4_294_967_295).
            bits_per_component: img.bits_per_component.and_then(|b| (b > 0).then(|| b as u32)),

            // Color space and filter are matched to &'static str — zero allocation.
            color_space: img.color_space.as_ref().map(color_space_name),
            filter: img.inner.info.filters.first().map(filter_name),

            // Compressed byte size: Stream<T>::len() returns the raw byte length
            // from the file range (Original) or the in-memory buffer (Generated)
            // without decoding the stream.  try_from is used instead of `as u32`
            // so a bogus/adversarial length > 4 GiB produces None rather than
            // a silently truncated wrong value.
            size: u32::try_from(img.inner.len()).ok(),

            // SMask is a reference to another Image stream; extract its object ID.
            smask: img.smask.map(|r| r.get_inner().id as u32),

            // Mask is either an array (colour-key) or a stream ref; report presence.
            mask: img.mask.as_ref().map(|_| true),

            // Decode array: small Vec<f32> (2 × channels), clone is cheap.
            decode: img.decode.clone(),
        });
    }

    (images, truncated)
}

/// Map a `ColorSpace` variant to a `&'static str` label.
/// No allocation — all names are compile-time constants.
#[inline]
fn color_space_name(cs: &ColorSpace) -> &'static str {
    match cs {
        ColorSpace::DeviceGray         => "DeviceGray",
        ColorSpace::DeviceRGB          => "DeviceRGB",
        ColorSpace::DeviceCMYK         => "DeviceCMYK",
        ColorSpace::Icc(_)             => "ICCBased",
        ColorSpace::CalGray(_)         => "CalGray",
        ColorSpace::CalRGB(_)          => "CalRGB",
        ColorSpace::CalCMYK(_)         => "CalCMYK",
        ColorSpace::Indexed(_, _, _)   => "Indexed",
        ColorSpace::Separation(_, _, _)=> "Separation",
        ColorSpace::DeviceN { .. }     => "DeviceN",
        ColorSpace::Pattern            => "Pattern",
        ColorSpace::Named(_)           => "Named",
        ColorSpace::Other(_)           => "Other",
    }
}

/// Map a `StreamFilter` variant to a `&'static str` label.
/// No allocation — all names are compile-time constants.
#[inline]
fn filter_name(f: &StreamFilter) -> &'static str {
    match f {
        StreamFilter::FlateDecode(_)      => "FlateDecode",
        StreamFilter::DCTDecode(_)        => "DCTDecode",
        StreamFilter::JPXDecode           => "JPXDecode",
        StreamFilter::CCITTFaxDecode(_)   => "CCITTFaxDecode",
        StreamFilter::JBIG2Decode(_)      => "JBIG2Decode",
        StreamFilter::LZWDecode(_)        => "LZWDecode",
        StreamFilter::RunLengthDecode     => "RunLengthDecode",
        StreamFilter::ASCIIHexDecode      => "ASCIIHexDecode",
        StreamFilter::ASCII85Decode       => "ASCII85Decode",
        StreamFilter::Crypt               => "Crypt",
    }
}
