//! Sequence operations for feature engineering
//!
//! Operations:
//! - len: Count elements in lists or characters in strings
//! - concat: Concatenate strings or lists of strings
//! - split_by_char: Split strings by delimiter characters
//! - sort: Sort lists in ascending or descending order
//! - clip_length: Truncate strings/lists to maximum length
//! - clip_bounds: Clamp numeric values to min/max bounds

// ============================================================================
// LENGTH
// ============================================================================

/// Get the length of a string (number of characters)
#[inline]
pub fn len_str(s: &str) -> usize {
    s.chars().count()
}

/// Get the length of a list
#[inline]
pub fn len_list<T>(items: &[T]) -> usize {
    items.len()
}

// ============================================================================
// CONCATENATE
// ============================================================================

/// Concatenate two strings
pub fn concat_str(a: &str, b: &str) -> String {
    let mut result = String::with_capacity(a.len() + b.len());
    result.push_str(a);
    result.push_str(b);
    result
}

/// Concatenate a list of strings
pub fn concat_list_str(strings: &[&str]) -> String {
    strings.join("")
}

// ============================================================================
// SPLIT BY CHARACTERS
// ============================================================================

/// Split a string by any of the delimiter characters
/// 
/// # Arguments
/// * `s` - The string to split
/// * `delimiters` - Characters to split on
pub fn split_by_char(s: &str, delimiters: &str) -> Vec<String> {
    if s.is_empty() {
        return Vec::new();
    }
    
    let delimiter_chars: Vec<char> = delimiters.chars().collect();
    
    s.split(|c: char| delimiter_chars.contains(&c))
        .filter(|part| !part.is_empty())
        .map(|part| part.to_string())
        .collect()
}

// ============================================================================
// SORT
// ============================================================================

/// Sort a list of i64 in ascending or descending order
pub fn sort_i64(values: &[i64], descending: bool) -> Vec<i64> {
    let mut result = values.to_vec();
    if descending {
        result.sort_by(|a, b| b.cmp(a));
    } else {
        result.sort();
    }
    result
}

/// Sort a list of f64 in ascending or descending order
pub fn sort_f64(values: &[f64], descending: bool) -> Vec<f64> {
    let mut result = values.to_vec();
    if descending {
        result.sort_by(|a, b| b.total_cmp(a));
    } else {
        result.sort_by(|a, b| a.total_cmp(b));
    }
    result
}

/// Sort a list of strings in ascending or descending order
pub fn sort_str(values: &[&str], descending: bool) -> Vec<String> {
    let mut result: Vec<String> = values.iter().map(|&s| s.to_string()).collect();
    if descending {
        result.sort_by(|a, b| b.cmp(a));
    } else {
        result.sort();
    }
    result
}

// ============================================================================
// CLIP LENGTH (Truncate strings/lists)
// ============================================================================

/// Clip a string to a maximum length (in characters)
pub fn clip_length_str(s: &str, max_len: usize) -> String {
    s.chars().take(max_len).collect()
}

/// Clip each string in a list to a maximum length
pub fn clip_length_list_str(strings: &[&str], max_len: usize) -> Vec<String> {
    strings
        .iter()
        .map(|&s| clip_length_str(s, max_len))
        .collect()
}

/// Clip a list to a maximum number of elements
pub fn clip_length_list<T: Clone>(items: &[T], max_len: usize) -> Vec<T> {
    items.iter().take(max_len).cloned().collect()
}

// ============================================================================
// CLIP BOUNDS (Clamp numeric values)
// ============================================================================

/// Clip i64 values to bounds [min, max]
#[inline]
pub fn clamp_bounds_i64(value: i64, min: i64, max: i64) -> i64 {
    value.clamp(min, max)
}

/// Clip f64 values to bounds [min, max]
#[inline]
pub fn clamp_bounds_f64(value: f64, min: f64, max: f64) -> f64 {
    value.clamp(min, max)
}

/// Clip a list of i64 values to bounds [min, max]
pub fn clamp_bounds_list_i64(values: &[i64], min: i64, max: i64) -> Vec<i64> {
    values.iter().map(|&v| v.clamp(min, max)).collect()
}

/// Clip a list of f64 values to bounds [min, max]
pub fn clamp_bounds_list_f64(values: &[f64], min: f64, max: f64) -> Vec<f64> {
    values.iter().map(|&v| v.clamp(min, max)).collect()
}