//! Byte Entropy Histogram Feature Extractor
//!
//! Computes a 260-dimensional feature vector using windowed entropy analysis:
//! - [0..256]: 16x16 entropy-byte histogram matrix (flattened)
//! - [256..260]: 4 statistical features (mean, std, max, min)
//!
//! Algorithm:
//! - Uses 2KB sliding windows with 1KB step size
//! - Calculates entropy of each window (binning bytes by upper 4 bits)
//! - Quantizes entropy into 16 bins
//! - Creates 2D histogram: entropy_bin x byte_bin
//!
//! CRITICAL: Processes slices independently to avoid false cross-slice adjacency

/// Number of features produced by byte entropy histogram
pub const DIMENSION: usize = 256 + 4; // 256 histogram bins + 4 statistical features

/// Window size for entropy calculation (2KB)
const WINDOW_SIZE: usize = 2048;

/// Step size for sliding window (1KB)
const STEP_SIZE: usize = 1024;

/// Maximum number of windows to process (for very large files)
const MAX_WINDOWS: usize = 1000;

/// Compute byte entropy histogram from a single buffer
///
/// This is the core algorithm that processes a contiguous memory region.
pub fn compute(data: &[u8]) -> Vec<f64> {
    let mut result = vec![0.0f64; DIMENSION];

    if data.is_empty() {
        return result;
    }

    let mut output = [[0i32; 16]; 16]; // 16x16 matrix for entropy-byte histogram

    if data.len() < WINDOW_SIZE {
        // Small file: process entire file as single window
        process_small_file(data, &mut output);
    } else {
        let max_start = data.len() - WINDOW_SIZE;
        let total_possible_windows = max_start / STEP_SIZE + 1;

        if total_possible_windows <= MAX_WINDOWS {
            // Medium file: process all windows
            process_medium_file(data, &mut output);
        } else {
            // Large file: use adaptive step to limit windows
            process_large_file(data, &mut output);
        }
    }

    // Flatten the 2D histogram into result [0..256]
    flatten_output(&output, &mut result[0..256]);

    // Calculate statistical features [256..260]
    let (histogram, stats) = result.split_at_mut(256);
    calculate_stats(histogram, stats);

    result
}

/// Compute byte entropy histogram from separate slices
///
/// CRITICAL: Processes each slice independently to prevent false adjacency.
/// Windows should not span across discontiguous memory regions.
pub fn compute_sliced(slices: &[Vec<u8>]) -> Vec<f64> {
    if slices.is_empty() {
        return vec![0.0f64; DIMENSION];
    }

    // Single slice: direct computation (optimal path)
    if slices.len() == 1 {
        return compute(&slices[0]);
    }

    // Multiple slices: process independently and combine with weighted average
    let mut combined_features = vec![0.0f64; DIMENSION];
    let mut total_weight = 0.0f64;

    for slice in slices {
        if slice.is_empty() {
            continue;
        }

        let slice_features = compute(slice);
        let weight = slice.len() as f64;

        // Weighted average combination (entropy is an intensive property)
        for i in 0..DIMENSION {
            combined_features[i] += slice_features[i] * weight;
        }

        total_weight += weight;
    }

    // Normalize by total weight
    if total_weight > 0.0 {
        for feature in &mut combined_features {
            *feature /= total_weight;
        }
    }

    combined_features
}

/// Process small file (smaller than window size)
fn process_small_file(data: &[u8], output: &mut [[i32; 16]; 16]) {
    let (hbin, counts) = entropy_bin_counts(data);
    
    // Add counts to output[hbin, :]
    for (i, &count) in counts.iter().enumerate() {
        output[hbin][i] += count;
    }
}

/// Process medium file (all windows fit within MAX_WINDOWS)
fn process_medium_file(data: &[u8], output: &mut [[i32; 16]; 16]) {
    let max_start = data.len() - WINDOW_SIZE;
    
    let mut start = 0;
    while start <= max_start {
        let window = &data[start..start + WINDOW_SIZE];
        let (hbin, counts) = entropy_bin_counts(window);
        
        for (i, &count) in counts.iter().enumerate() {
            output[hbin][i] += count;
        }
        
        start += STEP_SIZE;
    }
}

/// Process large file (use adaptive step to limit windows)
fn process_large_file(data: &[u8], output: &mut [[i32; 16]; 16]) {
    let max_start = data.len() - WINDOW_SIZE;
    let total_possible_windows = max_start / STEP_SIZE + 1;
    
    if total_possible_windows <= MAX_WINDOWS {
        // Still fits - process all windows
        process_medium_file(data, output);
    } else {
        // Too many windows - use adaptive step
        let adaptive_step = STEP_SIZE.max(max_start / MAX_WINDOWS);
        
        let mut start = 0;
        while start <= max_start {
            if start + WINDOW_SIZE > data.len() {
                break;
            }
            
            let window = &data[start..start + WINDOW_SIZE];
            let (hbin, counts) = entropy_bin_counts(window);
            
            for (i, &count) in counts.iter().enumerate() {
                output[hbin][i] += count;
            }
            
            start += adaptive_step;
        }
    }
}

/// Calculate entropy bin and byte counts for a window
///
/// Returns: (entropy_bin, [16 byte bin counts])
/// - Bins bytes using upper 4 bits (byte >> 4)
/// - Computes Shannon entropy
/// - Quantizes entropy to 0-15 range
fn entropy_bin_counts(block: &[u8]) -> (usize, [i32; 16]) {
    let mut bin_counts = [0i32; 16];
    
    // 1. Bin each byte using upper 4 bits
    for &byte in block {
        bin_counts[(byte >> 4) as usize] += 1;
    }
    
    // 2. Compute probabilities
    let window_size = block.len() as f64;
    let mut probabilities = [0.0f64; 16];
    for i in 0..16 {
        probabilities[i] = bin_counts[i] as f64 / window_size;
    }
    
    // 3. Compute Shannon entropy: H = -Σ(p * log2(p))
    let mut entropy = 0.0f64;
    for &p in &probabilities {
        if p > 0.0 {
            entropy -= p * p.log2();
        }
    }
    
    // 4. Quantize entropy to 0-15 range
    let hbin = if entropy < 8.0 {
        (2.0 * entropy).floor() as usize
    } else {
        15
    };
    
    (hbin, bin_counts)
}

/// Flatten 2D output matrix into result array (row-major order)
fn flatten_output(output: &[[i32; 16]; 16], result: &mut [f64]) {
    for i in 0..16 {
        for j in 0..16 {
            result[i * 16 + j] = output[i][j] as f64;
        }
    }
}

/// Calculate statistical features from histogram
fn calculate_stats(histogram: &[f64], stats: &mut [f64]) {
    // 1. Mean
    let sum: f64 = histogram.iter().sum();
    let mean = sum / 256.0;
    stats[0] = mean;
    
    // 2. Standard deviation
    let variance: f64 = histogram
        .iter()
        .map(|&val| {
            let diff = val - mean;
            diff * diff
        })
        .sum::<f64>() / 256.0;
    stats[1] = variance.sqrt();
    
    // 3. Max
    stats[2] = histogram.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    
    // 4. Min
    stats[3] = histogram.iter().copied().fold(f64::INFINITY, f64::min);
}

pub use crate::utils::shannon_entropy::compute_shannon_entropy;

/// Compute Shannon entropy from separate slices (weighted average)
///
/// CRITICAL: Processes each slice independently to get proper entropy.
/// Entropy is an intensive property - we compute per slice and average.
pub fn compute_shannon_entropy_sliced(slices: &[Vec<u8>]) -> f64 {
    if slices.is_empty() {
        return 0.0;
    }

    // Single slice: direct computation
    if slices.len() == 1 {
        return compute_shannon_entropy(&slices[0]);
    }

    // Multiple slices: weighted average of entropies
    let mut total_entropy_weight = 0.0;
    let mut total_weight = 0.0;

    for slice in slices {
        if slice.is_empty() {
            continue;
        }

        let entropy = compute_shannon_entropy(slice);
        let weight = slice.len() as f64;

        total_entropy_weight += entropy * weight;
        total_weight += weight;
    }

    if total_weight > 0.0 {
        total_entropy_weight / total_weight
    } else {
        0.0
    }
}
