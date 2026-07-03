//! Mathematical operations for feature engineering
//!
//! Operations:
//! - add: Addition of two numbers (i64, f64)
//! - subtract: Subtraction of two numbers (i64, f64)
//! - multiply: Multiplication of two numbers (i64, f64)
//! - div: Division of two numbers (i64, f64)
//! - mod: Modulo operation (i64, f64)
//! - abs: Absolute value (i64, f64)
//! - invert: Invert polarity/negate (i64, f64)
//! - log: Logarithm with custom base (single and vector, i64, f64)
//! - round: Round to nearest integer (f64)
//! - ceil: Custom ceiling (rounds up if decimal > 0.01)
//! - floor: Custom floor (rounds down if decimal < 0.99)

// ============================================================================
// ADDITION
// ============================================================================

/// Add two i64 integers
#[inline]
pub fn add_i64(a: i64, b: i64) -> i64 {
    a.wrapping_add(b)
}

/// Add two f64 floats
#[inline]
pub fn add_f64(a: f64, b: f64) -> f64 {
    a + b
}

// ============================================================================
// SUBTRACTION
// ============================================================================

/// Subtract one i64 from another
#[inline]
pub fn subtract_i64(a: i64, b: i64) -> i64 {
    a.wrapping_sub(b)
}

/// Subtract one f64 from another
#[inline]
pub fn subtract_f64(a: f64, b: f64) -> f64 {
    a - b
}

// ============================================================================
// MULTIPLICATION
// ============================================================================

/// Multiply two i64 integers
#[inline]
pub fn multiply_i64(a: i64, b: i64) -> i64 {
    a.wrapping_mul(b)
}

/// Multiply two f64 floats
#[inline]
pub fn multiply_f64(a: f64, b: f64) -> f64 {
    a * b
}

// ============================================================================
// DIVISION
// ============================================================================

/// Divide one i64 by another
#[inline]
pub fn div_i64(a: i64, b: i64) -> i64 {
    if b == 0 {
        0
    } else {
        a / b
    }
}

/// Divide one f64 by another
#[inline]
pub fn div_f64(a: f64, b: f64) -> f64 {
    if b == 0.0 {
        0.0
    } else {
        a / b
    }
}

// ============================================================================
// MODULO
// ============================================================================

/// Modulo operation for i64
/// Returns 0 if divisor is 0 to avoid panics
#[inline]
pub fn mod_i64(a: i64, b: i64) -> i64 {
    if b == 0 {
        0
    } else {
        a % b
    }
}

/// Modulo operation for f64
#[inline]
pub fn mod_f64(a: f64, b: f64) -> f64 {
    a % b
}

// ============================================================================
// ABSOLUTE VALUE
// ============================================================================

/// Absolute value of i64
#[inline]
pub fn abs_i64(value: i64) -> i64 {
    value.wrapping_abs()
}

/// Absolute value of f64
#[inline]
pub fn abs_f64(value: f64) -> f64 {
    value.abs()
}

// ============================================================================
// INVERT (POLARITY)
// ============================================================================

/// Invert polarity of i64 (negate)
#[inline]
pub fn invert_i64(value: i64) -> i64 {
    value.wrapping_neg()
}

/// Invert polarity of f64 (negate)
#[inline]
pub fn invert_f64(value: f64) -> f64 {
    -value
}

// ============================================================================
// LOGARITHM
// ============================================================================

/// Logarithm with custom base of a single f64
#[inline]
pub fn log_f64(value: f64, base: f64) -> f64 {
    value.log(base)
}

/// Logarithm with custom base of a vector of f64
pub fn log_vec_f64(values: &[f64], base: f64) -> Vec<f64> {
    values.iter().map(|&v| v.log(base)).collect()
}

/// Logarithm with custom base of a single i64 (converts to f64)
#[inline]
pub fn log_i64(value: i64, base: f64) -> f64 {
    (value as f64).log(base)
}

/// Logarithm with custom base of a vector of i64 (converts to f64)
pub fn log_vec_i64(values: &[i64], base: f64) -> Vec<f64> {
    values.iter().map(|&v| (v as f64).log(base)).collect()
}

// ============================================================================
// ROUNDING
// ============================================================================

/// Round f64 to nearest integer (0.5 rounds away from zero)
#[inline]
pub fn round_f64(value: f64) -> f64 {
    value.round()
}

/// Ceil: rounds up if decimal part > 0.01
#[inline]
pub fn ceil_f64(value: f64) -> f64 {
    let fract = value.fract().abs();
    if fract > 0.01 {
        value.ceil()
    } else {
        value.trunc()
    }
}

/// Floor: rounds down if decimal part < 0.99
#[inline]
pub fn floor_f64(value: f64) -> f64 {
    let fract = value.fract().abs();
    if fract < 0.99 {
        value.floor()
    } else {
        value.trunc()
    }
}