//! Model-required feature selection.
//!
//! `selector.onnx` selects a fixed-order feature subset per file type via constant
//! index arrays baked into its graph (`feature_indices_0` for PE, `feature_indices_1`
//! for PDF), indexing into a historical "full" feature space that had YARA-derived
//! features appended at the tail (18 fixed features, always last in both the PE and
//! PDF extraction chains -- see git history of `engineering::yara` /
//! `engineering::pdf::yara_features`, removed from this codebase).
//!
//! Since YARA was always appended last, removing it only truncates the tail -- it does
//! not shift any other feature's index. This module reconstructs the original layout
//! (live features, unchanged, followed by 18 zero-valued YARA placeholders) and applies
//! the same index selection used by the ONNX graph, so the Rust-produced vector already
//! matches the model's expected input order without relying on an in-graph Gather.
//!
//! Index arrays extracted directly from `selector.onnx`'s `feature_indices_0` /
//! `feature_indices_1` initializers (verified via `onnx` Python tooling against the
//! deployed model, not from the stale `onnx_model_features.txt` doc).

use crate::extractor::FeatureVector;

const YARA_PLACEHOLDER_NAMES: [&str; 18] = [
    "yara.rule_bins.avg",
    "yara.rule_bins.max",
    "yara.rule_bins.mode",
    "yara.rule_stats.total_rules_matched",
    "yara.string_bins.avg",
    "yara.string_bins.mode",
    "yara.string_bins.top_0",
    "yara.string_bins.top_1",
    "yara.string_bins.top_2",
    "yara.string_bins.top_3",
    "yara.string_bins.top_4",
    "yara.string_bins.top_5",
    "yara.string_bins.top_6",
    "yara.string_bins.top_7",
    "yara.string_stats.avg_strings_per_rule",
    "yara.string_stats.max_strings_per_rule",
    "yara.string_stats.rules_with_string_matches",
    "yara.string_stats.total_string_ids_matched",
];

/// PE branch (`m0`) selection: 427 indices into the 599-wide historical full PE space
/// (581 live features + 18 YARA placeholders), ascending, matching `nodes_featureids`
/// order inside `m0_TreeEnsembleClassifier`.
pub const PE_SELECTED_INDICES: [usize; 427] = [
    0, 1, 2, 4, 6, 7, 8, 9, 15, 16, 17, 19, 20, 22, 23, 26,
    27, 28, 29, 35, 36, 37, 38, 39, 41, 42, 43, 44, 45, 46, 47, 49,
    52, 53, 54, 56, 57, 58, 59, 60, 61, 62, 64, 65, 66, 67, 68, 69,
    71, 72, 74, 76, 78, 79, 80, 81, 82, 86, 89, 90, 91, 92, 95, 96,
    99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 111, 112, 114, 115, 116, 118,
    119, 120, 122, 123, 124, 125, 126, 128, 129, 130, 131, 132, 133, 134, 135, 137,
    138, 139, 140, 141, 142, 143, 144, 146, 147, 148, 149, 150, 151, 152, 153, 154,
    155, 156, 157, 159, 161, 162, 163, 164, 165, 166, 167, 170, 171, 172, 173, 175,
    176, 177, 178, 180, 181, 182, 184, 185, 186, 187, 188, 189, 190, 193, 194, 195,
    196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 207, 208, 209, 210, 211, 212,
    213, 214, 215, 216, 218, 222, 223, 224, 225, 226, 227, 228, 229, 230, 232, 233,
    234, 235, 237, 240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 251, 252, 253,
    254, 255, 257, 258, 259, 260, 261, 262, 263, 264, 266, 267, 268, 269, 270, 271,
    272, 273, 274, 275, 276, 277, 278, 279, 280, 281, 282, 284, 285, 286, 287, 288,
    290, 291, 292, 293, 294, 295, 296, 297, 298, 299, 301, 302, 305, 306, 307, 308,
    309, 310, 311, 312, 315, 318, 319, 320, 321, 322, 323, 325, 327, 329, 334, 335,
    336, 337, 338, 339, 340, 341, 342, 343, 344, 345, 346, 347, 348, 349, 350, 351,
    352, 353, 354, 355, 357, 359, 360, 361, 362, 363, 364, 365, 367, 369, 370, 371,
    373, 374, 375, 376, 377, 378, 379, 381, 382, 385, 386, 390, 391, 393, 400, 411,
    412, 413, 414, 415, 416, 417, 420, 421, 422, 423, 426, 428, 429, 430, 432, 433,
    434, 435, 436, 439, 440, 441, 442, 443, 444, 445, 447, 448, 449, 450, 451, 452,
    453, 454, 456, 458, 459, 460, 463, 464, 465, 466, 467, 468, 469, 470, 471, 472,
    473, 474, 475, 476, 479, 480, 482, 483, 484, 485, 487, 490, 496, 507, 511, 515,
    518, 523, 525, 527, 530, 532, 533, 534, 535, 536, 537, 538, 541, 543, 544, 545,
    546, 547, 548, 549, 550, 551, 553, 554, 555, 557, 558, 562, 565, 566, 567, 568,
    570, 571, 572, 573, 574, 575, 576, 577, 578, 579, 580, 581, 582, 583, 584, 585,
    586, 587, 588, 589, 590, 591, 592, 593, 595, 596, 598,
];

/// PDF branch (`m1`) selection: 293 indices into the 627-wide historical full PDF
/// space (609 live features + 18 YARA placeholders), ascending.
pub const PDF_SELECTED_INDICES: [usize; 293] = [
    28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 40, 41, 44, 51, 62,
    63, 67, 68, 69, 74, 78, 79, 80, 81, 82, 85, 88, 89, 91, 94, 95,
    96, 98, 100, 101, 104, 111, 114, 115, 119, 120, 121, 134, 135, 136, 138, 139,
    155, 157, 161, 163, 166, 167, 168, 169, 170, 171, 182, 192, 193, 194, 196, 198,
    200, 203, 204, 205, 206, 207, 209, 210, 212, 214, 215, 216, 217, 219, 221, 222,
    223, 224, 225, 226, 227, 229, 232, 234, 236, 237, 238, 239, 242, 244, 245, 246,
    247, 248, 249, 250, 253, 259, 260, 261, 262, 265, 266, 267, 269, 272, 273, 274,
    277, 281, 282, 283, 286, 292, 294, 295, 296, 297, 298, 299, 300, 301, 302, 303,
    305, 306, 307, 311, 313, 317, 318, 320, 321, 322, 326, 327, 328, 329, 330, 331,
    332, 334, 335, 337, 340, 341, 343, 344, 345, 346, 347, 348, 349, 350, 351, 352,
    353, 354, 355, 356, 357, 358, 359, 370, 373, 376, 377, 380, 383, 385, 386, 389,
    390, 394, 397, 399, 410, 411, 413, 414, 415, 416, 418, 419, 420, 421, 453, 455,
    457, 459, 460, 461, 462, 463, 465, 466, 467, 468, 469, 470, 471, 473, 476, 480,
    482, 488, 489, 490, 492, 493, 494, 495, 496, 497, 498, 499, 500, 501, 502, 503,
    504, 505, 509, 510, 511, 512, 515, 516, 519, 520, 522, 523, 524, 525, 526, 529,
    531, 533, 534, 537, 538, 539, 540, 541, 542, 543, 544, 545, 547, 549, 556, 560,
    561, 564, 567, 568, 574, 579, 582, 584, 585, 587, 588, 590, 591, 593, 594, 596,
    598, 599, 601, 602, 604, 605, 609, 610, 611, 612, 613, 614, 615, 616, 617, 618,
    619, 620, 623, 624, 626,
];

fn with_yara_placeholders(mut internal: FeatureVector) -> FeatureVector {
    for name in YARA_PLACEHOLDER_NAMES {
        internal.push(name, 0.0);
    }
    internal
}

fn select(full_space: &FeatureVector, indices: &[usize]) -> FeatureVector {
    let names = full_space.names();
    let values = full_space.values();
    let mut out = FeatureVector::with_capacity(indices.len());
    for &idx in indices {
        let value = values.get(idx).copied().unwrap_or(0.0);
        match names.get(idx) {
            Some(name) => out.push_owned(name.as_ref().to_string(), value),
            None => out.push_owned(format!("unknown_{}", idx), value),
        }
    }
    out
}

/// Reconstruct the model-required PE feature prefix (427-wide, exact `selector.onnx`
/// order) from the live internal PE feature vector, zero-filling the historical YARA
/// tail.
pub fn select_pe_required(internal: FeatureVector) -> FeatureVector {
    select(&with_yara_placeholders(internal), &PE_SELECTED_INDICES)
}

/// Reconstruct the model-required PDF feature prefix (293-wide, exact `selector.onnx`
/// order) from the live internal PDF feature vector, zero-filling the historical YARA
/// tail.
pub fn select_pdf_required(internal: FeatureVector) -> FeatureVector {
    select(&with_yara_placeholders(internal), &PDF_SELECTED_INDICES)
}
