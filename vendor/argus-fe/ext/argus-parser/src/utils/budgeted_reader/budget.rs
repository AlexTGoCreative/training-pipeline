//! Slice Pattern Configuration
//!
//! Defines configurable file slicing patterns without artificial limits.
//! Users have full control over slice sizes via the pattern configuration.

/// Slice pattern for configurable file slicing
///
/// Defines a flexible slicing strategy: [start, middle1, middle2, ..., end]
/// where each value is the size in bytes for that slice.
///
/// Example: `[2MB, 1MB, 1MB, 1MB, 2MB]` means:
/// - Start: 2MB from beginning
/// - Middle: Three 1MB slices distributed evenly in the middle section
/// - End: 2MB from the end
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlicePattern {
    /// Size of the start slice (bytes)
    pub start_size: usize,
    
    /// Sizes of middle slices (bytes), in priority order
    pub middle_sizes: Vec<usize>,
    
    /// Size of the end slice (bytes)
    pub end_size: usize,
}

impl SlicePattern {
    /// Create a new slice pattern
    pub fn new(start_size: usize, middle_sizes: Vec<usize>, end_size: usize) -> Self {
        Self {
            start_size,
            middle_sizes,
            end_size,
        }
    }
    
    /// Calculate total size of all slices
    pub fn total_size(&self) -> usize {
        self.start_size + self.middle_sizes.iter().sum::<usize>() + self.end_size
    }
    
    /// Fit middle slices into available middle section (Phase 2)
    ///
    /// Returns: (fitted_middle_sizes, gap_size)
    /// - fitted_middle_sizes: Middle slices that fit (may be subset or scaled)
    /// - gap_size: Space between slices for even distribution
    pub fn fit_middle_slices(&self, middle_section_size: u64) -> (Vec<usize>, u64) {
        let middle_section = middle_section_size as usize;
        let middle_total: usize = self.middle_sizes.iter().sum();
        
        // Case 1: All middle slices fit with room to spare
        if middle_total <= middle_section {
            let remaining = middle_section - middle_total;
            let n_slices = self.middle_sizes.len();
            let gap_size = if n_slices > 0 {
                remaining / (n_slices + 1)
            } else {
                0
            };
            
            return (self.middle_sizes.clone(), gap_size as u64);
        }
        
        // Case 2: Try removing slices from the back until they fit
        for keep_count in (1..=self.middle_sizes.len()).rev() {
            let subset: Vec<usize> = self.middle_sizes.iter()
                .take(keep_count)
                .copied()
                .collect();
            let subset_total: usize = subset.iter().sum();
            
            if subset_total <= middle_section {
                let remaining = middle_section - subset_total;
                let gap_size = remaining / (keep_count + 1);
                return (subset, gap_size as u64);
            }
        }
        
        // Case 3: Even 1 slice doesn't fit - scale it down
        if let Some(&first_size) = self.middle_sizes.first() {
            let scale_factor = middle_section as f64 / first_size as f64;
            let scaled_size = (first_size as f64 * scale_factor) as usize;
            
            // With scaling, gap will be 0 or very small
            let remaining = middle_section.saturating_sub(scaled_size);
            let gap_size = remaining / 2; // Before and after the single slice
            
            return (vec![scaled_size], gap_size as u64);
        }
        
        // No middle slices at all
        (Vec::new(), 0)
    }
}

