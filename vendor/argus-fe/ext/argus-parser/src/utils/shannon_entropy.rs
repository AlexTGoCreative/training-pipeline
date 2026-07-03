//! Shannon entropy over byte distributions.

/// Compute Shannon entropy over a byte slice.
///
/// Measures randomness/information content of data.
/// Returns a value between 0.0 (all same byte) and 8.0 (perfectly random).
pub fn compute_shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut histogram = [0u64; 256];
    for &byte in data {
        histogram[byte as usize] += 1;
    }

    let len = data.len() as f64;
    histogram
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let probability = count as f64 / len;
            -probability * probability.log2()
        })
        .sum()
}
