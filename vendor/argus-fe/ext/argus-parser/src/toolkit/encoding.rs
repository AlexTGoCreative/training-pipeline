//! Encoding and transformation operations for feature engineering
//!
//! Operations:
//! - tokenize: Convert characters/strings to integer tokens
//! - lower: Lowercase strings/characters
//! - cull: Remove non-alphanumeric characters
//! - murmurhash: Hash strings to bins using MurmurHash

// ============================================================================
// TOKENIZE
// ============================================================================

/// Tokenize a single character to its Unicode code point
#[inline]
pub fn tokenize_char(c: char) -> u32 {
    c as u32
}

/// Tokenize a string to a vector of Unicode code points
pub fn tokenize_str(s: &str) -> Vec<u32> {
    s.chars().map(|c| c as u32).collect()
}

// ============================================================================
// LOWERCASE
// ============================================================================

/// Convert a character to lowercase
#[inline]
pub fn lower_char(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

/// Convert a string to lowercase
#[inline]
pub fn lower_str(s: &str) -> String {
    s.to_lowercase()
}

// ============================================================================
// CULL (Remove non-alphanumeric)
// ============================================================================

/// Remove non-alphanumeric characters from a char
#[inline]
pub fn cull_char(c: char) -> Option<char> {
    if c.is_alphanumeric() {
        Some(c)
    } else {
        None
    }
}

/// Remove non-alphanumeric characters from a string
pub fn cull_str(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).collect()
}

// ============================================================================
// MURMURHASH
// ============================================================================

use murmur3::murmur3_32;
use std::io::Cursor;

/// Hash a single string to a bin number using MurmurHash3
/// 
/// # Arguments
/// * `s` - The string to hash
/// * `num_bins` - The number of bins
pub fn murmurhash_str(s: &str, num_bins: u32) -> u32 {
    if num_bins == 0 {
        return 0;
    }
    // Use the murmur3 crate for correct, optimized implementation
    let mut cursor = Cursor::new(s.as_bytes());
    let hash = murmur3_32(&mut cursor, 0).unwrap_or(0);
    hash % num_bins
}

/// Hash multiple strings to bin numbers using MurmurHash3
/// 
/// # Arguments
/// * `strings` - The strings to hash
/// * `num_bins` - The number of bins 
pub fn murmurhash_vec(strings: &[&str], num_bins: u32) -> Vec<u32> {
    strings.iter().map(|s| murmurhash_str(s, num_bins)).collect()
}