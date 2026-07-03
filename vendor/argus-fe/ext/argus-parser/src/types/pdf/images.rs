//! PDF image resource type.

use serde::Serialize;

/// Metadata for a single image XObject found in the PDF.
///
/// Fields map 1-to-1 to the PDF `ImageDict` stream entries.
/// All fields are `Option` — a value is `None` when the PDF omits that entry
/// (which is allowed for several fields) or when the field is not accessible
/// through the pdf-rs public API (see individual field docs).
#[derive(Debug, Serialize, Default)]
pub struct ImageInfo {
    /// Image width in samples (pixels on screen / device pixels).
    pub width: Option<u32>,

    /// Image height in samples.
    pub height: Option<u32>,

    /// Bits per colour component (1, 2, 4, 8, or 16).
    pub bits_per_component: Option<u32>,

    /// Colour space name — `&'static str` because all valid names are known at
    /// compile time (DeviceRGB, DeviceCMYK, ICCBased, Indexed, etc.).
    pub color_space: Option<&'static str>,

    /// Primary compression filter name (FlateDecode, DCTDecode / JPEG,
    /// JPXDecode / JPEG2000, CCITTFaxDecode, JBIG2Decode, …).
    /// Only the *first* filter is reported; chained filters are uncommon for images.
    pub filter: Option<&'static str>,

    /// Compressed byte size of the image stream as stored in the file.
    ///
    /// Sourced from `Stream::len()`, which returns the byte length of the
    /// original file range without decoding the stream.
    pub size: Option<u32>,

    /// Object ID of the soft-mask (SMask) stream, if present.
    /// A soft mask adds per-pixel transparency to the image.
    pub smask: Option<u32>,

    /// `true` when a colour-key or stencil mask is attached to this image.
    /// The mask can be either an array (colour-key range) or a stream ref;
    /// presence is indicated here rather than the raw value for simplicity.
    pub mask: Option<bool>,

    /// Decode array — maps image sample values to colour-space component values.
    /// Length = 2 × number of colour components (e.g. [0.0, 1.0] for greyscale,
    /// [0.0, 1.0, 0.0, 1.0, 0.0, 1.0] for RGB).
    /// Elements are `f32` as specified in the PDF standard.
    pub decode: Option<Vec<f32>>,
}
