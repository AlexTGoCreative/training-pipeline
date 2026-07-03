//! PDF font type definitions

use serde::Serialize;

/// Font descriptor metadata (subset of the PDF FontDescriptor dictionary)
#[derive(Debug, Serialize, Default, Clone)]
pub struct FontDescriptorInfo {
    pub font_weight: Option<f32>,
    pub flags: Option<u32>,
    pub italic_angle: Option<f32>,
    pub ascent: Option<f32>,
    pub descent: Option<f32>,
    pub cap_height: Option<f32>,
    pub stem_v: Option<f32>,
    /// Bounding box as [left, bottom, right, top]
    pub font_bbox: Option<Vec<f32>>,
}

/// Information about a single PDF font resource
#[derive(Debug, Serialize, Default, Clone)]
pub struct FontInfo {
    /// Font subtype (Type0, Type1, TrueType, Type3, CIDFontType0, CIDFontType2, MMType1)
    pub subtype: Option<&'static str>,
    /// Base font name from the font dictionary
    pub base_font: Option<String>,
    /// Encoding name (WinAnsiEncoding, MacRomanEncoding, Identity-H, etc.)
    pub encoding: Option<String>,
    /// Whether the font program is embedded in the PDF
    pub embedded: Option<bool>,
    /// Font descriptor properties
    pub font_descriptor: FontDescriptorInfo,
}
