//! PDF font extraction
//!
//! Uses `File::scan()` for a single sequential pass over all file objects.
//! Every `Type = Font` dictionary is found regardless of nesting depth —
//! page resources, Form XObjects, Patterns, AcroForm DR — without any
//! page-tree traversal.  Deduplicates by object ID so the same font appears
//! once.
//!
//! # Embedded check
//! Instead of calling `font.embedded_data(resolver).is_some()` — which fully
//! decompresses the font stream (100–500 KB per font) just to check a boolean
//! — we inspect the `FontDescriptor` fields (`font_file`, `font_file2`,
//! `font_file3`) for presence directly.

use std::collections::HashSet;

use pdf::font::Font;
use pdf::object::Object;

use crate::types::pdf::fonts::{FontInfo, FontDescriptorInfo};
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};
use super::shared::{PdfFile, ScannedObject};

const MAX_FONTS: usize = 2000;

pub fn extract_fonts(
    pdf_file: Option<&PdfFile<'_>>,
    font_items: Vec<ScannedObject>,
    error_collector: &mut ErrorCollector,
) -> Vec<FontInfo> {
    let Some(file) = pdf_file else {
        return Vec::new();
    };
    collect_component_part(BinaryComponent::PDFFonts, error_collector, || {
        Some(extract_fonts_impl(file, font_items))
    })
    .unwrap_or_default()
}

fn extract_fonts_impl(file: &PdfFile<'_>, font_items: Vec<ScannedObject>) -> Vec<FontInfo> {
    let resolver = file.resolver();
    let mut fonts = Vec::new();
    let mut seen_ids: HashSet<u64> = HashSet::new();

    // `font_items` is pre-filtered to `/Type = /Font` dicts by the combined
    // scan in `pdf_collector` — no full-file scan here.
    for (plain_ref, primitive) in font_items.into_iter() {
        if fonts.len() >= MAX_FONTS {
            break;
        }
        if !seen_ids.insert(plain_ref.id) {
            continue;
        }
        let font = match Font::from_primitive(primitive, &resolver) {
            Ok(f) => f,
            Err(_) => continue,
        };

        let base_font = font.name.as_ref().map(|n| n.as_str().to_string());
        let subtype = Some(font_type_name(font.subtype));
        let encoding = font.encoding.as_ref().map(|enc| base_encoding_name(&enc.base).to_owned());
        let embedded = Some(has_embedded_data(&font));
        let font_descriptor = extract_descriptor(&font);

        fonts.push(FontInfo {
            subtype,
            base_font,
            encoding,
            embedded,
            font_descriptor,
        });
    }

    fonts
}

/// Check whether the font has an embedded font program by inspecting
/// `FontDescriptor` fields directly — no stream decompression.
fn has_embedded_data(font: &pdf::font::Font) -> bool {
    use pdf::font::FontData;

    match &font.data {
        FontData::Type1(t) | FontData::TrueType(t) => {
            t.font_descriptor.as_ref().is_some_and(|d| {
                d.font_file.is_some() || d.font_file2.is_some() || d.font_file3.is_some()
            })
        }
        FontData::CIDFontType0(c) | FontData::CIDFontType2(c) => {
            let d = &c.font_descriptor;
            d.font_file.is_some() || d.font_file2.is_some() || d.font_file3.is_some()
        }
        FontData::Type0(t0) => {
            t0.descendant_fonts.first().is_some_and(|df| {
                let inner = df.data();
                match &inner.data {
                    FontData::CIDFontType0(c) | FontData::CIDFontType2(c) => {
                        let d = &c.font_descriptor;
                        d.font_file.is_some() || d.font_file2.is_some() || d.font_file3.is_some()
                    }
                    _ => false,
                }
            })
        }
        // Type3 glyphs are content streams; FontDescriptor is optional and rarely present.
        // MMType1 is also uncommon. Both map to FontData::Other (raw dictionary).
        FontData::Other(_) => false,
    }
}

fn descriptor_to_info(d: &pdf::font::FontDescriptor) -> FontDescriptorInfo {
    FontDescriptorInfo {
        font_weight: d.font_weight,
        flags: Some(d.flags),
        italic_angle: Some(d.italic_angle),
        ascent: d.ascent,
        descent: d.descent,
        cap_height: d.cap_height,
        stem_v: Some(d.stem_v),
        font_bbox: Some(vec![
            d.font_bbox.left,
            d.font_bbox.bottom,
            d.font_bbox.right,
            d.font_bbox.top,
        ]),
    }
}

fn extract_descriptor(font: &pdf::font::Font) -> FontDescriptorInfo {
    use pdf::font::FontData;

    match &font.data {
        FontData::Type1(t) | FontData::TrueType(t) => {
            match t.font_descriptor.as_ref() {
                Some(d) => descriptor_to_info(d),
                None => FontDescriptorInfo::default(),
            }
        }
        FontData::CIDFontType0(c) | FontData::CIDFontType2(c) => {
            descriptor_to_info(&c.font_descriptor)
        }
        FontData::Type0(t0) => {
            t0.descendant_fonts
                .first()
                .and_then(|df| {
                    let inner = df.data();
                    match &inner.data {
                        FontData::CIDFontType0(c) | FontData::CIDFontType2(c) => {
                            Some(descriptor_to_info(&c.font_descriptor))
                        }
                        _ => None,
                    }
                })
                .unwrap_or_default()
        }
        // Type3 glyphs are content streams; FontDescriptor is optional and rarely present.
        // MMType1 is also uncommon. Both map to FontData::Other (raw dictionary).
        FontData::Other(_) => FontDescriptorInfo::default(),
    }
}

fn font_type_name(ft: pdf::font::FontType) -> &'static str {
    use pdf::font::FontType;
    match ft {
        FontType::Type0 => "Type0",
        FontType::Type1 => "Type1",
        FontType::MMType1 => "MMType1",
        FontType::Type3 => "Type3",
        FontType::TrueType => "TrueType",
        FontType::CIDFontType0 => "CIDFontType0",
        FontType::CIDFontType2 => "CIDFontType2",
    }
}

fn base_encoding_name(enc: &pdf::encoding::BaseEncoding) -> &str {
    use pdf::encoding::BaseEncoding;
    match enc {
        BaseEncoding::StandardEncoding => "StandardEncoding",
        BaseEncoding::SymbolEncoding => "SymbolEncoding",
        BaseEncoding::MacRomanEncoding => "MacRomanEncoding",
        BaseEncoding::WinAnsiEncoding => "WinAnsiEncoding",
        BaseEncoding::MacExpertEncoding => "MacExpertEncoding",
        BaseEncoding::IdentityH => "Identity-H",
        BaseEncoding::None => "None",
        BaseEncoding::Other(s) => s.as_str(),
    }
}
