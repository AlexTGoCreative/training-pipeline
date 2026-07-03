//! Shared helpers for PDF feature extractors.

/// Convert an f32 value to f64 via its shortest decimal string representation.
///
/// The argus-parser stores PDF numbers as f32 (inherited from the `pdf`
/// crate which uses `Primitive::Number(f32)`).  When those values are serialised
/// to JSON and parsed by Python they go through a lossless round-trip:
///
///   f32 → Ryu shortest-decimal string → Python float (f64)
///
/// A plain `v as f64` bit-extends the f32 mantissa and produces a slightly
/// different value (e.g. `35.87f32 as f64` = `35.87000274658203…` while the
/// JSON round-trip gives exactly `35.87`).  This function replicates the same
/// path so Rust feature values match Python.
#[inline]
pub fn f32_to_f64(v: f32) -> f64 {
    v.to_string().parse().unwrap_or(v as f64)
}

/// Convert a 4-element f32 rect to f64 using the JSON-compatible round-trip.
#[inline]
pub fn rect_f32_to_f64(r: [f32; 4]) -> [f64; 4] {
    [f32_to_f64(r[0]), f32_to_f64(r[1]), f32_to_f64(r[2]), f32_to_f64(r[3])]
}
