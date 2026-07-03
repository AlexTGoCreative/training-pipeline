//! Extraction Configuration
//!
//! Format-agnostic orthogonal configuration:
//! - WHAT to extract (features)
//! - HOW parser reads (parser strategy)
//! - HOW to slice data (global slice strategy)
//!
//! Works with any file format: PE (LIEF), PDF (lopdf), ELF (goblin), etc.

use crate::utils::budgeted_reader::budget::SlicePattern;

/// Global slicing strategy (applies to all features that support slicing)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SliceStrategy {
    /// Use entire file
    Full,
    
    /// Use custom slice pattern
    Pattern(SlicePattern),
}

/// Configuration for extraction: combines features and strategies
#[derive(Debug, Clone)]
pub struct ExtractionConfig {
    /// What features to extract
    pub features: FeatureSet,
    
    /// How to read for structure parsing (format-agnostic)
    pub parser_strategy: ParserStrategy,
    
    /// Global slicing strategy (applies to byte_features, etc.)
    pub slice_strategy: SliceStrategy,

    /// Optional image subtype hint from the engine (`PNG`, `JPEG`, …) to skip magic detection.
    pub image_format_hint: Option<String>,
}

/// Sub-options for embedded object extraction.
/// `usize::MAX` on a sub-field means "extract all" (no cap).
/// `0` means that sub-feature is disabled.
#[derive(Debug, Clone, Default)]
pub struct EmbeddedObjectsConfig {
    /// Maximum number of embedded files to extract (polyglot payloads, etc.).
    pub max_files: usize,
    /// Maximum number of hyperlinks to extract.
    pub max_hyperlinks: usize,
}

impl EmbeddedObjectsConfig {
    /// Returns `true` if at least one sub-feature is requested.
    pub fn is_enabled(&self) -> bool {
        self.max_files > 0 || self.max_hyperlinks > 0
    }
}

/// Feature set - what to extract (format-agnostic)
#[derive(Debug, Clone)]
pub struct FeatureSet {
    /// Extract file structure using format-specific parser
    /// - PE: LIEF (imports, exports, sections, etc.)
    /// - PDF: lopdf (pages, metadata, etc.)
    pub parse_structure: bool,
    
    /// Extract byte-level features (histogram + entropy)
    /// All byte features are extracted together for efficiency
    pub byte_features: bool,

    /// Run structural security checks (anomaly detection, extension mismatches, etc.).
    /// Currently implemented for images; extensible to other types.
    pub security_report: bool,

    /// Embedded object extraction (files + hyperlinks).
    /// All-zero default means disabled. Use `embedded_objects.is_enabled()` to check.
    pub embedded_objects: EmbeddedObjectsConfig,
}

/// Strategy for reading data for structure parsing (format-agnostic)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParserStrategy {
    /// Parse from original file path
    /// - Parser may mmap entire file
    /// - Best for small files or parsers that handle memory efficiently
    DirectFile,
    
    /// Parse from temp buffer with limited size
    /// - Prevents parser from mmapping full file
    /// - PE/LIEF: 512KB buffer (headers only)
    /// - PDF: May need different size depending on structure
    /// - ELF: Typically works with smaller buffers
    TempBuffer { size: usize },
}

/// Strategy for reading data for byte-level features
/// Note: Actual slicing is controlled by global slice_strategy
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ByteDataReadStrategy {
    /// Use global slice_strategy (respects slice:full or slice:pattern)
    UseSlicing,
}

impl ExtractionConfig {
    /// Create new config with explicit settings
    pub fn new(features: FeatureSet, parser_strategy: ParserStrategy, slice_strategy: SliceStrategy) -> Self {
        Self {
            features,
            parser_strategy,
            slice_strategy,
            image_format_hint: None,
        }
    }
    
    /// Default: Return only common_data (no features)
    /// User must explicitly specify features and slice strategy
    pub fn default() -> Self {
        Self {
            features: FeatureSet {
                parse_structure: false,
                byte_features: false,
                security_report: false,
                embedded_objects: EmbeddedObjectsConfig::default(),
            },
            parser_strategy: ParserStrategy::TempBuffer { size: 512 * 1024 }, // 512KB for PE
            slice_strategy: SliceStrategy::Full,
            image_format_hint: None,
        }
    }
    
    
    /// Parse feature string from C API
    /// 
    /// Format: "feature[:strategy],...,slice:strategy"
    /// 
    /// Features:
    /// - "structure" or "lief" (backwards compat) - Parse file structure
    ///   Strategies: "direct" or "temp[:SIZE_KB]" (default: temp:512)
    /// - "byte_features" or "bytes" - Byte-level features (histogram + entropy)
    /// - "embedded_objects" - Extract embedded files + hyperlinks (unlimited)
    ///   Sub-options separated by '/' (each optional, can be combined):
    ///   - "embedded_objects:files[:N]"                 - files only, up to N (default: unlimited)
    ///   - "embedded_objects:hyperlinks[:N]"            - hyperlinks only, up to N (default: unlimited)
    ///   - "embedded_objects:files:N/hyperlinks:M"      - both, with individual caps
    ///   - "embedded_objects:files/hyperlinks"          - both, unlimited
    ///   Backward-compat aliases: "embedded_files[:N]", "hyperlinks[:N]", "max_hyperlinks:N"
    /// - "security_report" - Structural security / anomaly checks
    /// 
    /// Global slice strategy (applies to all features):
    /// - "slice:full" - Use entire file for all features
    /// - "slice:START" - Start only (e.g., "slice:1024" = 1MB from beginning)
    /// - "slice:START:END" - Start + End (e.g., "slice:1024:2048" = 1MB start, 2MB end)
    /// - "slice:START:MIDDLE...:END" - Full pattern (e.g., "slice:2048:1024:1024:2048")
    ///   Example: "slice:2048:1024:512:2048" means:
    ///     - Start: 2048 KB (2MB)
    ///     - Middle: [1024, 512] KB (two middle slices)
    ///     - End: 2048 KB (2MB)
    /// - No slice specified - Default to full
    /// 
    /// Examples:
    /// - "byte_features,slice:1024" - Start only (1MB from beginning)
    /// - "byte_features,slice:1024:2048" - Start + End (1MB start, 2MB end)
    /// - "structure:temp,byte_features,slice:2048:1024:1024:2048" - Full pattern
    /// - "structure:direct,byte_features,slice:full" - Full file
    /// - "structure:temp,byte_features" - Full file (no slice specified)
    /// - "structure,embedded_objects:files:20"               - up to 20 embedded files
    /// - "structure,embedded_objects:hyperlinks:20"           - up to 20 hyperlinks
    /// - "structure,embedded_objects:files:10/hyperlinks:50" - both, individual caps
    /// - "structure,embedded_objects"                         - all files + hyperlinks, unlimited
    /// - "structure,security_report"                          - run security checks
    /// - "image_format:PNG"                                   - skip magic detect (engine extension hint)
    pub fn from_string(s: &str) -> Self {
        let mut requested_features = FeatureSet {
            parse_structure: false,
            byte_features: false,
            security_report: false,
            embedded_objects: EmbeddedObjectsConfig::default(),
        };
        // Intermediate accumulators for embedded_objects sub-options.
        let mut eo_max_files: usize = 0;
        let mut eo_max_hyperlinks: usize = 0;
        let mut parser_strategy = ParserStrategy::TempBuffer { size: 512 * 1024 };
        let mut slice_strategy_found = false;
        let mut slice_strategy = SliceStrategy::Full;
        let mut image_format_hint: Option<String> = None;
        
        // First pass: collect requested features and slice strategy
        for part in s.split(',') {
            let tokens: Vec<&str> = part.trim().split(':').collect();
            let feature_name = tokens[0];
            
            match feature_name {
                // Structure parsing (format-agnostic)
                s if s.eq_ignore_ascii_case("structure") || s.eq_ignore_ascii_case("lief") => {
                    requested_features.parse_structure = true;
                    
                    // Parse strategy: direct, temp, or temp:SIZE_KB
                    if tokens.len() >= 2 {
                        let strategy = tokens[1];
                        parser_strategy = if strategy.eq_ignore_ascii_case("direct")
                            || strategy.eq_ignore_ascii_case("full") {
                            ParserStrategy::DirectFile
                        } else if strategy.eq_ignore_ascii_case("temp") {
                            if tokens.len() >= 3 {
                                // "structure:temp:SIZE_KB"
                                let size_kb = tokens[2].parse().unwrap_or(512);
                                let size = size_kb * 1024;  // Convert KB to bytes
                                ParserStrategy::TempBuffer { size }
                            } else {
                                // "structure:temp" (default 512KB)
                                ParserStrategy::TempBuffer { size: 512 * 1024 }
                            }
                        } else {
                            // Unknown strategy, use default
                            ParserStrategy::TempBuffer { size: 512 * 1024 }
                        };
                    }
                }
                // Byte features (grouped: histogram + entropy)
                s if s.eq_ignore_ascii_case("byte_features") 
                  || s.eq_ignore_ascii_case("bytes")
                  || s.eq_ignore_ascii_case("histogram") 
                  || s.eq_ignore_ascii_case("byte_histogram")
                  || s.eq_ignore_ascii_case("entropy")
                  || s.eq_ignore_ascii_case("byte_entropy") => {
                    // Only enable if no extra tokens (strict: "byte_features" not "byte_features:something")
                    if tokens.len() == 1 {
                        requested_features.byte_features = true;
                    }
                }
                // Global slice strategy
                s if s.eq_ignore_ascii_case("slice") => {
                    slice_strategy_found = true;
                    
                    if tokens.len() >= 2 {
                        let strategy = tokens[1];
                        
                        if strategy.eq_ignore_ascii_case("full") {
                            slice_strategy = SliceStrategy::Full;
                        } else {
                            // Parse as slice sizes: slice:START[:MIDDLE...]:END
                            let sizes: Vec<usize> = tokens[1..]
                                .iter()
                                .filter_map(|s| s.parse::<usize>().ok())
                                .map(|kb| kb * 1024)  // Convert KB to bytes
                                .collect();
                            
                            if sizes.len() == 1 {
                                // Only START (e.g., "slice:1024")
                                let pattern = SlicePattern::new(sizes[0], vec![], 0);
                                slice_strategy = SliceStrategy::Pattern(pattern);
                            } else if sizes.len() == 2 {
                                // START + END (e.g., "slice:1024:2048")
                                let pattern = SlicePattern::new(sizes[0], vec![], sizes[1]);
                                slice_strategy = SliceStrategy::Pattern(pattern);
                            } else if sizes.len() >= 3 {
                                // START + MIDDLE(S) + END (e.g., "slice:1024:512:2048")
                                let start_size = sizes[0];
                                let end_size = *sizes.last().unwrap();
                                let middle_sizes = sizes[1..sizes.len()-1].to_vec();
                                
                                let pattern = SlicePattern::new(start_size, middle_sizes, end_size);
                                slice_strategy = SliceStrategy::Pattern(pattern);
                            }
                        }
                    }
                }
                // embedded_objects — sub-options use '/' as separator so they fit in one token
                s if s.eq_ignore_ascii_case("embedded_objects") => {
                    // Use the raw part to parse sub-options — the pre-split `tokens` can't
                    // handle slashes embedded inside a colon-delimited token.
                    let rest = part.trim()[feature_name.len()..].trim_start_matches(':');

                    if rest.is_empty() {
                        // bare "embedded_objects" → both unlimited
                        eo_max_files = usize::MAX;
                        eo_max_hyperlinks = usize::MAX;
                    } else {
                        for sub in rest.split('/') {
                            let sub_parts: Vec<&str> = sub.split(':').collect();
                            match sub_parts[0] {
                                s if s.eq_ignore_ascii_case("files") => {
                                    eo_max_files = sub_parts.get(1)
                                        .and_then(|s| s.parse::<usize>().ok())
                                        .unwrap_or(usize::MAX);
                                }
                                s if s.eq_ignore_ascii_case("hyperlinks") => {
                                    eo_max_hyperlinks = sub_parts.get(1)
                                        .and_then(|s| s.parse::<usize>().ok())
                                        .unwrap_or(usize::MAX);
                                }
                                _ => {
                                    eo_max_files = usize::MAX;
                                    eo_max_hyperlinks = usize::MAX;
                                }
                            }
                        }
                    }
                }
                // Backward-compat: "embedded_files[:N]", "deepscan"
                s if s.eq_ignore_ascii_case("embedded_files")
                  || s.eq_ignore_ascii_case("extract_embedded")
                  || s.eq_ignore_ascii_case("deepscan") => {
                    eo_max_files = tokens.get(1)
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(usize::MAX);
                }
                // Backward-compat: "hyperlinks[:N]", "max_hyperlinks:N"
                s if s.eq_ignore_ascii_case("hyperlinks")
                  || s.eq_ignore_ascii_case("max_hyperlinks") => {
                    eo_max_hyperlinks = tokens.get(1)
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(usize::MAX);
                }
                // Security report
                s if s.eq_ignore_ascii_case("security_report") => {
                    requested_features.security_report = true;
                }
                // Image format hint (engine passes known subtype to skip magic detect)
                s if s.eq_ignore_ascii_case("image_format") => {
                    if tokens.len() >= 2 {
                        image_format_hint = Some(tokens[1].to_ascii_uppercase());
                    }
                }
                _ => {}
            }
        }
        
        // Validation: If byte_features requested but no slice strategy, disable byte_features
        let final_features = FeatureSet {
            parse_structure: requested_features.parse_structure,
            byte_features: requested_features.byte_features && slice_strategy_found,
            security_report: requested_features.security_report,
            embedded_objects: EmbeddedObjectsConfig {
                max_files: eo_max_files,
                max_hyperlinks: eo_max_hyperlinks,
            },
        };
        
        Self {
            features: final_features,
            parser_strategy,
            slice_strategy,
            image_format_hint,
        }
    }
}
