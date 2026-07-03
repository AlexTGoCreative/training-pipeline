"""
Feature Filtering Script for SageMaker Pipeline

This script transforms tabular data (CSV/Parquet) for ML feature filtering.
It applies a configurable chain of transformations to clean and filter features
before model training.

Supported transformations:
- drop_duplicates: Remove duplicate rows (by feature values)
- drop_conflicting_labels: Remove rows with same features but different labels
- drop_low_variance: Remove features with variance below threshold
- drop_correlated: Remove highly correlated features (keeps first of each pair)
- drop_nan_columns: Remove columns with NaN ratio above threshold
- drop_nan_rows: Remove rows with NaN count above threshold
- replace_inf: Replace inf/-inf values with 0 (or a custom value)
- replace_nan: Replace NaN values with 0 (or a custom value)
- clip_values: Clip feature values to a min/max range
- select_k_best_mutual_info: Select top K features using mutual information
- select_by_rf_importance: Select features using Random Forest importance
- split: Split data into train/test/val sets

Input:
    One or more S3 paths to parquet files (comma-separated).
    Each parquet must have columns: 'id', 'label', and feature columns.

Output:
    Transformed parquet/CSV files and metadata in /opt/ml/processing/output.

Usage:
    python filter_features.py \\
        --s3-input-data s3://bucket/path/features.parquet \\
        --transformations '[{"transform": "drop_duplicates"}, ...]'
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import List, Dict, Any, Tuple, Optional

import numpy as np
import pandas as pd

from common.s3 import download_from_s3

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def load_data(s3_paths: str) -> pd.DataFrame:
    """
    Download and load parquet data from one or more S3 locations.

    Args:
        s3_paths: Comma-separated S3 paths. Each path can be a direct
                  .parquet file or an S3 prefix (directory).
    """
    import boto3
    from urllib.parse import urlparse

    paths = [p.strip() for p in s3_paths.split(",") if p.strip()]
    logger.info(f"Loading data from {len(paths)} S3 path(s)")

    parquet_files: List[str] = []

    for path in paths:
        if path.rstrip('/').endswith('.parquet'):
            parquet_files.append(path)
            logger.info(f"  Direct file: {path}")
        else:
            parsed = urlparse(path)
            bucket = parsed.netloc
            prefix = parsed.path.lstrip('/')
            if not prefix.endswith('/'):
                prefix += '/'
            s3_client = boto3.client('s3')
            paginator = s3_client.get_paginator('list_objects_v2')
            count = 0
            for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
                for obj in page.get('Contents', []):
                    if obj['Key'].endswith('.parquet'):
                        parquet_files.append(f"s3://{bucket}/{obj['Key']}")
                        count += 1
            logger.info(f"  Prefix {path} -> {count} parquet file(s)")

    if not parquet_files:
        raise FileNotFoundError(f"No .parquet files found in: {paths}")

    logger.info(f"Total parquet files to load: {len(parquet_files)}")

    tmp_dir = Path("/tmp/input_parquet")
    tmp_dir.mkdir(parents=True, exist_ok=True)

    dfs = []
    for i, s3_file in enumerate(parquet_files):
        local_path = tmp_dir / f"part_{i}.parquet"
        download_from_s3(s3_file, str(local_path))
        part_df = pd.read_parquet(local_path)
        logger.info(f"  [{i+1}/{len(parquet_files)}] {s3_file}: {len(part_df):,} rows")
        dfs.append(part_df)

    df = pd.concat(dfs, ignore_index=True)
    logger.info(f"Data loaded: {len(df):,} rows, {len(df.columns)} columns")

    if 'label' in df.columns:
        logger.info(f"Label distribution:\n{df['label'].value_counts().to_string()}")

    return df


# ---------------------------------------------------------------------------
# Individual transformations
# ---------------------------------------------------------------------------

def _get_feature_columns(df: pd.DataFrame) -> List[str]:
    """Return column names that are features (everything except id and label)."""
    return [c for c in df.columns if c not in ('id', 'label')]


def apply_drop_duplicates(df: pd.DataFrame, params: Dict[str, Any]) -> pd.DataFrame:
    """
    Remove duplicate rows based on feature columns.
    
    Params:
        subset: list of column names to check (default: all feature columns)
        keep: 'first', 'last', or False (default: 'first')
    """
    subset = params.get("subset", _get_feature_columns(df))
    keep = params.get("keep", "first")
    before = len(df)
    df = df.drop_duplicates(subset=subset, keep=keep).reset_index(drop=True)
    logger.info(f"  drop_duplicates: {before} -> {len(df)} rows (removed {before - len(df)})")
    return df


def apply_drop_conflicting_labels(df: pd.DataFrame, params: Dict[str, Any]) -> pd.DataFrame:
    """
    Remove rows where identical feature vectors have different labels.
    
    This is critical for ML training — conflicting labels confuse the model.
    """
    feature_cols = _get_feature_columns(df)
    before = len(df)

    # Hash feature rows for grouping
    feature_hashes = pd.util.hash_pandas_object(df[feature_cols], index=False)
    df = df.copy()
    df['_fhash'] = feature_hashes

    # Find groups with more than one unique label
    label_counts = df.groupby('_fhash')['label'].nunique()
    conflicting = label_counts[label_counts > 1].index

    if len(conflicting) > 0:
        mask = df['_fhash'].isin(conflicting)
        conflict_count = mask.sum()
        logger.warning(f"  Found {conflict_count} rows with conflicting labels — dropping them")
        df = df[~mask]

    df = df.drop(columns=['_fhash']).reset_index(drop=True)
    logger.info(f"  drop_conflicting_labels: {before} -> {len(df)} rows (removed {before - len(df)})")
    return df


def apply_drop_low_variance(df: pd.DataFrame, params: Dict[str, Any]) -> pd.DataFrame:
    """
    Remove feature columns with variance below threshold.
    
    Params:
        threshold: float (default: 0.00001)
    """
    threshold = params.get("threshold", 0.00001)
    feature_cols = _get_feature_columns(df)
    before_cols = len(feature_cols)

    variances = df[feature_cols].var()
    keep = variances[variances >= threshold].index.tolist()
    drop = [c for c in feature_cols if c not in keep]

    df = df.drop(columns=drop)
    logger.info(f"  drop_low_variance (threshold={threshold}): {before_cols} -> {len(keep)} features (removed {len(drop)})")
    return df


def apply_drop_correlated(df: pd.DataFrame, params: Dict[str, Any]) -> pd.DataFrame:
    """
    Remove highly correlated features (keeps first of each correlated pair).
    
    Params:
        threshold: float (default: 0.95)
    """
    threshold = params.get("threshold", 0.95)
    feature_cols = _get_feature_columns(df)
    before_cols = len(feature_cols)

    corr_matrix = df[feature_cols].corr().abs()
    upper = corr_matrix.where(np.triu(np.ones(corr_matrix.shape), k=1).astype(bool))
    to_drop = [col for col in upper.columns if any(upper[col] > threshold)]

    df = df.drop(columns=to_drop)
    logger.info(f"  drop_correlated (threshold={threshold}): {before_cols} -> {before_cols - len(to_drop)} features (removed {len(to_drop)})")
    return df


def apply_drop_nan_columns(df: pd.DataFrame, params: Dict[str, Any]) -> pd.DataFrame:
    """
    Remove feature columns where NaN ratio exceeds threshold.
    
    Params:
        threshold: float, max fraction of NaN allowed (default: 0.5)
    """
    threshold = params.get("threshold", 0.5)
    feature_cols = _get_feature_columns(df)
    before_cols = len(feature_cols)

    nan_ratio = df[feature_cols].isna().mean()
    to_drop = nan_ratio[nan_ratio > threshold].index.tolist()

    df = df.drop(columns=to_drop)
    logger.info(f"  drop_nan_columns (threshold={threshold}): {before_cols} -> {before_cols - len(to_drop)} features (removed {len(to_drop)})")
    return df


def apply_drop_nan_rows(df: pd.DataFrame, params: Dict[str, Any]) -> pd.DataFrame:
    """
    Remove rows where NaN count exceeds threshold.
    
    Params:
        max_nan: int, max NaN values per row (default: 0)
    """
    max_nan = params.get("max_nan", 0)
    feature_cols = _get_feature_columns(df)
    before = len(df)

    nan_counts = df[feature_cols].isna().sum(axis=1)
    df = df[nan_counts <= max_nan].reset_index(drop=True)
    logger.info(f"  drop_nan_rows (max_nan={max_nan}): {before} -> {len(df)} rows (removed {before - len(df)})")
    return df


def apply_replace_inf(df: pd.DataFrame, params: Dict[str, Any]) -> pd.DataFrame:
    """
    Replace inf/-inf values in feature columns.
    
    Params:
        value: replacement value (default: 0)
    """
    value = params.get("value", 0)
    feature_cols = _get_feature_columns(df)

    inf_count = np.isinf(df[feature_cols].values).sum()
    df[feature_cols] = df[feature_cols].replace([np.inf, -np.inf], value)
    logger.info(f"  replace_inf: replaced {inf_count} infinite values with {value}")
    return df


def apply_replace_nan(df: pd.DataFrame, params: Dict[str, Any]) -> pd.DataFrame:
    """
    Replace NaN values in feature columns.
    
    Params:
        value: replacement value (default: 0)
    """
    value = params.get("value", 0)
    feature_cols = _get_feature_columns(df)

    nan_count = df[feature_cols].isna().sum().sum()
    df[feature_cols] = df[feature_cols].fillna(value)
    logger.info(f"  replace_nan: replaced {nan_count} NaN values with {value}")
    return df


def apply_clip_values(df: pd.DataFrame, params: Dict[str, Any]) -> pd.DataFrame:
    """
    Clip feature values to a min/max range.
    
    Params:
        min_value: float or None (default: None — use -1e15)
        max_value: float or None (default: None — use 1e15)
    """
    min_val = params.get("min_value", -1e15)
    max_val = params.get("max_value", 1e15)
    feature_cols = _get_feature_columns(df)

    df[feature_cols] = df[feature_cols].clip(lower=min_val, upper=max_val)
    logger.info(f"  clip_values: clipped to [{min_val}, {max_val}]")
    return df


def apply_select_k_best_mutual_info(df: pd.DataFrame, params: Dict[str, Any]) -> pd.DataFrame:
    """
    Select top K features using mutual information with labels.

    Params:
        k: int or float. If int, keep that many features. If float (0-1), keep that fraction.
           (default: 0.8 = keep 80%)
        score_func: "classif" | "regression" | "auto" (default: "auto").
           "auto" uses mutual_info_classif when all label values are integers,
           and mutual_info_regression when labels are continuous (e.g. soft/probability labels).
    """
    from sklearn.feature_selection import SelectKBest, mutual_info_classif, mutual_info_regression

    k_param = params.get("k", 0.8)
    feature_cols = _get_feature_columns(df)

    if isinstance(k_param, float) and 0 < k_param < 1:
        k = max(1, int(len(feature_cols) * k_param))
    else:
        k = int(k_param)
    k = min(k, len(feature_cols))

    X = df[feature_cols].values
    y = df['label'].values

    score_func_param = params.get("score_func", "auto")
    if score_func_param == "auto":
        is_continuous = y.dtype.kind == "f" and not np.all(y == y.astype(int))
        score_func = mutual_info_regression if is_continuous else mutual_info_classif
    elif score_func_param == "regression":
        score_func = mutual_info_regression
    else:
        score_func = mutual_info_classif

    logger.info(f"  select_k_best_mutual_info: using {score_func.__name__} for label type '{y.dtype}'")
    selector = SelectKBest(score_func, k=k)

    selector.fit(X, y)
    mask = selector.get_support()
    keep_cols = [c for c, m in zip(feature_cols, mask) if m]
    drop_cols = [c for c in feature_cols if c not in keep_cols]

    df = df.drop(columns=drop_cols)
    logger.info(f"  select_k_best_mutual_info (k={k}): {len(feature_cols)} -> {len(keep_cols)} features")
    return df


def apply_select_by_rf_importance(df: pd.DataFrame, params: Dict[str, Any]) -> pd.DataFrame:
    """
    Select features using Random Forest importance.
    
    Params:
        threshold: str or float — 'median', 'mean', or a float value (default: 'median')
        n_estimators: int (default: 100)
        random_state: int (default: 42)
    """
    from sklearn.feature_selection import SelectFromModel
    from sklearn.ensemble import RandomForestClassifier

    threshold = params.get("threshold", "median")
    n_estimators = params.get("n_estimators", 100)
    random_state = params.get("random_state", 42)
    feature_cols = _get_feature_columns(df)

    rf = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=10,
        random_state=random_state,
        n_jobs=-1,
        class_weight='balanced'
    )
    selector = SelectFromModel(rf, threshold=threshold)
    X = df[feature_cols].values
    y = df['label'].values

    selector.fit(X, y)
    mask = selector.get_support()
    keep_cols = [c for c, m in zip(feature_cols, mask) if m]
    drop_cols = [c for c in feature_cols if c not in keep_cols]

    df = df.drop(columns=drop_cols)
    logger.info(f"  select_by_rf_importance (threshold={threshold}, trees={n_estimators}): {len(feature_cols)} -> {len(keep_cols)} features")
    return df


def apply_split(df: pd.DataFrame, params: Dict[str, Any], output_dir: Path) -> pd.DataFrame:
    """
    Split data into train/test/val sets and save to output directory.
    
    Params:
        train_ratio: float (default: 0.7)
        test_ratio: float (default: 0.2)
        val_ratio: float (default: 0.1)
        random_state: int (default: 42)
        shuffle: bool (default: True)
        stratify: bool (default: True)
        output_format: 'parquet' or 'csv' (default: 'parquet')
    """
    from sklearn.model_selection import train_test_split

    train_ratio = params.get("train_ratio", 0.7)
    test_ratio = params.get("test_ratio", 0.2)
    val_ratio = params.get("val_ratio", 0.1)
    random_state = params.get("random_state", 42)
    shuffle = params.get("shuffle", True)
    stratify = params.get("stratify", True)
    output_format = params.get("output_format", "parquet")

    total = train_ratio + test_ratio + val_ratio
    if abs(total - 1.0) > 1e-6:
        raise ValueError(f"Ratios must sum to 1.0, got {total}")

    stratify_col = df['label'] if stratify and 'label' in df.columns else None

    # First split: train+val vs test
    if test_ratio > 0:
        train_val, test_df = train_test_split(
            df, test_size=test_ratio, random_state=random_state,
            shuffle=shuffle, stratify=stratify_col
        )
    else:
        train_val = df
        test_df = pd.DataFrame(columns=df.columns)

    # Second split: train vs val
    if val_ratio > 0 and len(train_val) > 0:
        val_adj = val_ratio / (train_ratio + val_ratio)
        strat_remaining = train_val['label'] if stratify and 'label' in train_val.columns else None
        train_df, val_df = train_test_split(
            train_val, test_size=val_adj, random_state=random_state,
            shuffle=shuffle, stratify=strat_remaining
        )
    else:
        train_df = train_val
        val_df = pd.DataFrame(columns=df.columns)

    # Save splits
    splits = {'train': train_df, 'test': test_df, 'val': val_df}
    for name, split_df in splits.items():
        if output_format == 'csv':
            path = output_dir / f"{name}.csv"
            split_df.to_csv(str(path), index=False)
        else:
            path = output_dir / f"{name}.parquet"
            split_df.to_parquet(str(path), index=False)
        logger.info(f"  Saved {name}: {len(split_df):,} rows -> {path.name}")

    # Save scale_pos_weight for XGBoost
    labels = train_df['label'].values
    neg = (labels == 0).sum()
    pos = (labels == 1).sum()
    scale_pos_weight = float(neg / pos) if pos > 0 else 1.0
    with open(output_dir / "scale_pos_weight.json", 'w') as f:
        json.dump({"scale_pos_weight": scale_pos_weight}, f, indent=2)
    logger.info(f"  scale_pos_weight: {scale_pos_weight:.4f} (neg={neg}, pos={pos})")

    logger.info(f"  Split complete: train={len(train_df):,}, test={len(test_df):,}, val={len(val_df):,}")
    return df


# ---------------------------------------------------------------------------
# Transformation dispatcher
# ---------------------------------------------------------------------------

TRANSFORMATIONS = {
    "drop_duplicates": apply_drop_duplicates,
    "drop_conflicting_labels": apply_drop_conflicting_labels,
    "drop_low_variance": apply_drop_low_variance,
    "drop_correlated": apply_drop_correlated,
    "drop_nan_columns": apply_drop_nan_columns,
    "drop_nan_rows": apply_drop_nan_rows,
    "replace_inf": apply_replace_inf,
    "replace_nan": apply_replace_nan,
    "clip_values": apply_clip_values,
    "select_k_best_mutual_info": apply_select_k_best_mutual_info,
    "select_by_rf_importance": apply_select_by_rf_importance,
    "split": None,  # handled separately (needs output_dir)
}


def apply_transformation(
    df: pd.DataFrame,
    transform_type: str,
    params: Dict[str, Any],
    output_dir: Path
) -> pd.DataFrame:
    """Apply a single transformation to the DataFrame."""
    if transform_type == "split":
        return apply_split(df, params, output_dir)

    handler = TRANSFORMATIONS.get(transform_type)
    if handler is None:
        raise ValueError(f"Unknown transformation type: {transform_type}")
    return handler(df, params)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
    s3_input_data = config["s3_input_data"]
    transformations = config["transformations"]

    logger.info(f"Loaded {len(transformations)} transformation(s) from config")

    # Create output directory
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Load data
    logger.info("=" * 80)
    logger.info("LOADING DATA")
    logger.info("=" * 80)
    df = load_data(",".join(s3_input_data))

    # Track metadata
    metadata = {
        "input_paths": s3_input_data,
        "rows_initial": len(df),
        "columns_initial": len(df.columns),
        "features_initial": len(_get_feature_columns(df)),
        "transformations_applied": [],
    }

    # Apply transformations in order
    for idx, config in enumerate(transformations):
        transform_type = config.get("transform")
        if not transform_type:
            logger.error(f"Transformation {idx + 1} missing 'transform' field — skipping")
            continue

        logger.info(f"\n{'=' * 80}")
        logger.info(f"TRANSFORMATION {idx + 1}/{len(transformations)}: {transform_type}")
        logger.info(f"{'=' * 80}")

        params = {k: v for k, v in config.items() if k != "transform"}
        df = apply_transformation(df, transform_type, params, output_dir)

        step_info = {
            "step": idx + 1,
            "transform": transform_type,
            "params": params,
            "rows_after": len(df),
            "features_after": len(_get_feature_columns(df)),
        }
        metadata["transformations_applied"].append(step_info)

    # Save final output
    logger.info(f"\n{'=' * 80}")
    logger.info("SAVING RESULTS")
    logger.info(f"{'=' * 80}")

    output_path = output_dir / "features.parquet"
    df.to_parquet(str(output_path), index=False)
    logger.info(f"Saved transformed data: {output_path} ({len(df):,} rows, {len(df.columns)} columns)")

    # Save selected feature names (for inference pipeline)
    feature_cols = _get_feature_columns(df)
    with open(output_dir / "selected_features.json", 'w') as f:
        json.dump(feature_cols, f, indent=2)
    logger.info(f"Saved selected feature names: {len(feature_cols)} features")

    # Save metadata
    metadata["rows_final"] = len(df)
    metadata["columns_final"] = len(df.columns)
    metadata["features_final"] = len(feature_cols)
    metadata["reduction_rows"] = metadata["rows_initial"] - len(df)
    metadata["reduction_features"] = metadata["features_initial"] - len(feature_cols)

    with open(output_dir / "transform_metadata.json", 'w') as f:
        json.dump(metadata, f, indent=2, default=str)
    logger.info(f"Saved transformation metadata")

    # Summary
    logger.info(f"\n{'=' * 80}")
    logger.info("SUMMARY")
    logger.info(f"{'=' * 80}")
    logger.info(f"  Rows:     {metadata['rows_initial']:,} -> {metadata['rows_final']:,} (removed {metadata['reduction_rows']:,})")
    logger.info(f"  Features: {metadata['features_initial']} -> {metadata['features_final']} (removed {metadata['reduction_features']})")
    logger.info(f"  Output:   {output_dir}")
    logger.info(f"  Files:    {[f.name for f in output_dir.glob('*')]}")
