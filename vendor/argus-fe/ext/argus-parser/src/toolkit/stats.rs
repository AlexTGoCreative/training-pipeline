//! Statistical operations for feature engineering
//!
//! Operations:
//! - mode: Find the most frequent item in a list
//! - mode_k: Find k most frequent items with counts
//! - avg: Calculate average of numeric lists
//! - histogram: Count occurrences of each element
//! - entropy: Compute entropy on numeric lists
//! - top_k: Find k largest values from a list
//! - normalize: Scale lists based on normalization value

use std::collections::{HashMap, BinaryHeap};
use std::hash::Hash;
use std::cmp::Ordering;

// ============================================================================
// MODE
// ============================================================================

/// Find the most frequent item in a list.
/// Ties are broken by picking the smallest value (deterministic).
pub fn mode<T: Eq + Hash + Clone + Ord>(items: &[T]) -> Option<T> {
    if items.is_empty() {
        return None;
    }
    
    let counts = histogram(items);
    
    // Find max count, break ties by smallest value for determinism
    counts
        .into_iter()
        .max_by(|(a_item, a_count), (b_item, b_count)| {
            a_count.cmp(b_count).then_with(|| b_item.cmp(a_item))
        })
        .map(|(item, _)| (*item).clone())
}

// ============================================================================
// AVERAGE
// ============================================================================

/// Calculate average of i64 list
pub fn avg_i64(values: &[i64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let sum: i64 = values.iter().sum();
    sum as f64 / values.len() as f64
}

/// Calculate average of f64 list
pub fn avg_f64(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let sum: f64 = values.iter().sum();
    sum / values.len() as f64
}

// ============================================================================
// HISTOGRAM
// ============================================================================

/// Create a histogram (count occurrences) of elements in a list
/// Returns a HashMap with element -> count mappings
pub fn histogram<T: Eq + Hash>(items: &[T]) -> HashMap<&T, usize> {
    let mut counts = HashMap::new();
    for item in items {
        *counts.entry(item).or_insert(0) += 1;
    }
    counts
}

// ============================================================================
// ENTROPY
// ============================================================================

/// Compute Shannon entropy of i64 list
pub fn entropy_i64(values: &[i64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    
    let counts = histogram(values);
    let total = values.len() as f64;
    
    counts
        .values()
        .map(|&count| {
            let probability = count as f64 / total;
            -probability * probability.log2()
        })
        .sum()
}

/// Compute Shannon entropy of f64 list
pub fn entropy_f64(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }

    let mut counts = HashMap::new();
    for value in values {
        *counts.entry(value.to_bits()).or_insert(0) += 1;
    }
    
    let total = values.len() as f64;
    
    counts
        .values()
        .map(|&count| {
            let probability = count as f64 / total;
            -probability * probability.log2()
        })
        .sum()
}

// ============================================================================
// MODE_K (Most Frequent Items)
// ============================================================================

/// Helper struct for heap-based mode_k
#[derive(Eq, PartialEq)]
struct CountItem<'a, T> {
    item: &'a T,
    count: usize,
}

impl<'a, T: Eq> Ord for CountItem<'a, T> {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap: reverse comparison
        other.count.cmp(&self.count)
    }
}

impl<'a, T: Eq> PartialOrd for CountItem<'a, T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Find the k most frequent items from a list
/// Returns a vector of (item, count) pairs sorted by count (descending),
/// with ties broken by smallest value (deterministic).
pub fn mode_k<T: Eq + Hash + Clone + Ord>(items: &[T], k: usize) -> Vec<(T, usize)> {
    if items.is_empty() || k == 0 {
        return Vec::new();
    }
    
    let counts = histogram(items);
    
    // If k >= unique items, just sort everything
    if k >= counts.len() {
        let mut result: Vec<_> = counts
            .into_iter()
            .map(|(item, count)| ((*item).clone(), count))
            .collect();
        result.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        return result;
    }
    
    // Use min-heap to keep top k
    let mut heap = BinaryHeap::with_capacity(k + 1);
    
    for (item, count) in &counts {
        heap.push(CountItem {
            item,
            count: *count,
        });
        
        // Keep heap size at k
        if heap.len() > k {
            heap.pop();
        }
    }
    
    // Extract from heap, clone only the final k items, and sort descending by count, then ascending by value
    let mut result: Vec<_> = heap
        .into_iter()
        .map(|ci| ((*ci.item).clone(), ci.count))  
        .collect();
    result.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    
    result
}

// ============================================================================
// TOP_K (Largest Values)
// ============================================================================

/// Get the k largest values from a list (sorted descending)
/// Returns a vector of the top k values
pub fn top_k_i64(values: &[i64], k: usize) -> Vec<i64> {
    if values.is_empty() || k == 0 {
        return Vec::new();
    }
    
    let k = k.min(values.len());
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| b.cmp(a)); // Descending order
    sorted.truncate(k);
    sorted
}

/// Get the k largest values from a list (sorted descending)
/// Returns a vector of the top k values
pub fn top_k_f64(values: &[f64], k: usize) -> Vec<f64> {
    if values.is_empty() || k == 0 {
        return Vec::new();
    }
    
    let k = k.min(values.len());
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| b.partial_cmp(a).unwrap_or(Ordering::Equal)); // Descending order
    sorted.truncate(k);
    sorted
}

// ============================================================================
// NORMALIZE
// ============================================================================

/// Normalize i64 list
/// 
/// # Arguments
/// * `values` - The list to normalize
/// * `norm_value` - Optional normalization value (defaults to max value in list)
/// * `clip` - If true, clip values above norm_value; if false, apply log to excess
pub fn normalize_i64(values: &[i64], norm_value: Option<f64>, clip: bool) -> Vec<f64> {
    if values.is_empty() {
        return Vec::new();
    }
    
    let norm = norm_value.unwrap_or_else(|| {
        *values.iter().max().unwrap() as f64
    });
    
    if norm == 0.0 {
        return vec![0.0; values.len()];
    }
    
    values
        .iter()
        .map(|&v| {
            let v_f64 = v as f64;
            if v_f64 <= norm {
                v_f64 / norm
            } else if clip {
                1.0 // Clip to norm value (which becomes 1.0 after normalization)
            } else {
                // Apply log to the excess
                let excess = v_f64 - norm;
                (norm + excess.ln()) / norm
            }
        })
        .collect()
}

/// Normalize f64 list
/// 
/// # Arguments
/// * `values` - The list to normalize
/// * `norm_value` - Optional normalization value (defaults to max value in list)
/// * `clip` - If true, clip values above norm_value; if false, apply log to excess
pub fn normalize_f64(values: &[f64], norm_value: Option<f64>, clip: bool) -> Vec<f64> {
    if values.is_empty() {
        return Vec::new();
    }
    
    let norm = norm_value.unwrap_or_else(|| {
        values.iter().copied().fold(f64::NEG_INFINITY, f64::max)
    });
    
    if norm == 0.0 {
        return vec![0.0; values.len()];
    }
    
    values
        .iter()
        .map(|&v| {
            if v <= norm {
                v / norm
            } else if clip {
                1.0 // Clip to norm value (which becomes 1.0 after normalization)
            } else {
                // Apply log to the excess
                let excess = v - norm;
                (norm + excess.ln()) / norm
            }
        })
        .collect()
}