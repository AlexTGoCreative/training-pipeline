//! Byte Histogram Feature Extractor
//!
//! Computes a 266-dimensional feature vector:
//! - [0]: Total file size
//! - [1..257]: Normalized histogram (256 byte values, 0-255)
//! - [257..266]: 9 statistical features (mean, std, max, min, unique_bytes, diversity, ascii_ratio, null_ratio, high_byte_ratio)

/// Number of features produced by byte histogram
pub const DIMENSION: usize = 1 + 256 + 9; // total_size + 256 histogram bins + 9 statistical features

/// Chunk size for processing files (64KB chunks for optimal cache performance)
const CHUNK_SIZE: usize = 64 * 1024;

/// Compute byte histogram features from aggregated data
///
/// This function processes concatenated slices as a single buffer, which is correct
/// for histogram calculation since byte order doesn't matter.
///
/// Returns a 266-dimensional feature vector.
pub fn compute(data: &[u8]) -> Vec<f64> {
    let mut result = vec![0.0f64; DIMENSION];

    if data.is_empty() {
        return result;
    }

    // Count byte frequencies
    let mut histogram = [0u32; 256];
    
    // Process in chunks for better cache performance
    for chunk in data.chunks(CHUNK_SIZE) {
        for &byte in chunk {
            histogram[byte as usize] += 1;
        }
    }

    let size = data.len();
    let inv_total = 1.0f64 / size as f64;

    // [0] Total size
    result[0] = size as f64;

    // [1..257] Normalized histogram
    for i in 0..256 {
        result[i + 1] = histogram[i] as f64 * inv_total;
    }

    // Calculate statistical features [257..266]
    let mut idx = 257;

    // 1. byte_hist_mean - mean of raw histogram counts (equals size/256)
    let mean_val = size as f64 / 256.0;
    result[idx] = mean_val as f64;
    idx += 1;

    // 2. byte_hist_std - standard deviation of raw histogram counts
    let variance: f64 = histogram
        .iter()
        .map(|&count| {
            let diff = count as f64 - mean_val;
            diff * diff
        })
        .sum::<f64>() / 256.0;
    result[idx] = variance.sqrt() as f64;
    idx += 1;

    // 3. byte_hist_max - maximum count
    let max_count = *histogram.iter().max().unwrap();
    result[idx] = max_count as f64;
    idx += 1;

    // 4. byte_hist_min - minimum count
    let min_count = *histogram.iter().min().unwrap();
    result[idx] = min_count as f64;
    idx += 1;

    // 5. byte_hist_unique_bytes - number of unique byte values
    let unique_bytes = histogram.iter().filter(|&&count| count > 0).count();
    result[idx] = unique_bytes as f64;
    idx += 1;

    // 6. byte_hist_byte_diversity - ratio of unique bytes to 256
    result[idx] = unique_bytes as f64 / 256.0;
    idx += 1;

    // 7. byte_hist_ascii_ratio - ratio of ASCII printable characters (32-126)
    let ascii_count: u32 = histogram[32..127].iter().sum();
    result[idx] = ascii_count as f64 * inv_total;
    idx += 1;

    // 8. byte_hist_null_ratio - ratio of null bytes (0x00)
    result[idx] = histogram[0] as f64 * inv_total;
    idx += 1;

    // 9. byte_hist_high_byte_ratio - ratio of high bytes (128-255)
    let high_byte_count: u32 = histogram[128..256].iter().sum();
    result[idx] = high_byte_count as f64 * inv_total;

    result
}

/// Compute Shannon entropy from histogram
///
/// Given a byte histogram (256 values), compute Shannon entropy.
/// This avoids recomputing the histogram if you already have it.
///
/// # Arguments
/// * `histogram` - 256-element array of byte counts (not normalized)
/// * `total_size` - Total number of bytes (sum of histogram)
///
/// # Returns
/// Shannon entropy value between 0.0 (all same byte) and 8.0 (perfectly random)
pub fn compute_shannon_entropy_from_histogram(histogram: &[u32; 256], total_size: usize) -> f64 {
    if total_size == 0 {
        return 0.0;
    }

    let len = total_size as f64;
    histogram
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let probability = count as f64 / len;
            -probability * probability.log2()
        })
        .sum()
}

/// Compute byte histogram from sliced data (uses aggregated approach)
///
/// For histogram calculation, we can simply concatenate slices or process them
/// separately - the result is identical since order doesn't matter.
/// This function accepts separate slices for API consistency but treats them as one buffer.
pub fn compute_sliced(slices: &[Vec<u8>]) -> Vec<f64> {
    if slices.is_empty() {
        return vec![0.0f64; DIMENSION];
    }

    // Single slice: direct computation (optimal path)
    if slices.len() == 1 {
        return compute(&slices[0]);
    }

    // Multiple slices: aggregate and compute
    // For histogram, concatenation is mathematically equivalent to separate processing
    let total_size: usize = slices.iter().map(|s| s.len()).sum();
    let mut histogram = [0u32; 256];

    // Count frequencies across all slices
    for slice in slices {
        for &byte in slice.iter() {
            histogram[byte as usize] += 1;
        }
    }

    // Build result vector
    let mut result = vec![0.0f64; DIMENSION];
    let inv_total = 1.0f64 / total_size as f64;

    // [0] Total size
    result[0] = total_size as f64;

    // [1..257] Normalized histogram
    for i in 0..256 {
        result[i + 1] = histogram[i] as f64 * inv_total;
    }

    // Calculate statistical features [257..266]
    let mut idx = 257;

    // 1. byte_hist_mean
    let mean_val = total_size as f64 / 256.0;
    result[idx] = mean_val as f64;
    idx += 1;

    // 2. byte_hist_std
    let variance: f64 = histogram
        .iter()
        .map(|&count| {
            let diff = count as f64 - mean_val;
            diff * diff
        })
        .sum::<f64>() / 256.0;
    result[idx] = variance.sqrt() as f64;
    idx += 1;

    // 3. byte_hist_max
    let max_count = *histogram.iter().max().unwrap();
    result[idx] = max_count as f64;
    idx += 1;

    // 4. byte_hist_min
    let min_count = *histogram.iter().min().unwrap();
    result[idx] = min_count as f64;
    idx += 1;

    // 5. byte_hist_unique_bytes
    let unique_bytes = histogram.iter().filter(|&&count| count > 0).count();
    result[idx] = unique_bytes as f64;
    idx += 1;

    // 6. byte_hist_byte_diversity
    result[idx] = unique_bytes as f64 / 256.0;
    idx += 1;

    // 7. byte_hist_ascii_ratio
    let ascii_count: u32 = histogram[32..127].iter().sum();
    result[idx] = ascii_count as f64 * inv_total;
    idx += 1;

    // 8. byte_hist_null_ratio
    result[idx] = histogram[0] as f64 * inv_total;
    idx += 1;

    // 9. byte_hist_high_byte_ratio
    let high_byte_count: u32 = histogram[128..256].iter().sum();
    result[idx] = high_byte_count as f64 * inv_total;

    result
}