"""Generate statistics for tabular (parquet) feature data."""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional, Callable
from datetime import datetime, timezone

import numpy as np
import pandas as pd

from common.s3 import download_from_s3

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Statistic computation functions
# ---------------------------------------------------------------------------

def compute_min(df: pd.DataFrame) -> Dict[str, float]:
    """Minimum value per feature."""
    return {col: float(df[col].min()) for col in df.columns}


def compute_max(df: pd.DataFrame) -> Dict[str, float]:
    """Maximum value per feature."""
    return {col: float(df[col].max()) for col in df.columns}


def compute_mean(df: pd.DataFrame) -> Dict[str, float]:
    """Arithmetic mean per feature."""
    return {col: float(df[col].mean()) for col in df.columns}


def compute_median(df: pd.DataFrame) -> Dict[str, float]:
    """Median per feature."""
    return {col: float(df[col].median()) for col in df.columns}


def compute_std(df: pd.DataFrame) -> Dict[str, float]:
    """Standard deviation per feature."""
    return {col: float(df[col].std()) for col in df.columns}


def compute_variance(df: pd.DataFrame) -> Dict[str, float]:
    """Variance per feature."""
    return {col: float(df[col].var()) for col in df.columns}


def compute_sum(df: pd.DataFrame) -> Dict[str, float]:
    """Sum of values per feature."""
    return {col: float(df[col].sum()) for col in df.columns}


def compute_skewness(df: pd.DataFrame) -> Dict[str, float]:
    """Skewness (distribution asymmetry) per feature."""
    return {col: float(df[col].skew()) for col in df.columns}


def compute_kurtosis(df: pd.DataFrame) -> Dict[str, float]:
    """Kurtosis (distribution tailedness) per feature."""
    return {col: float(df[col].kurtosis()) for col in df.columns}


def compute_mode(df: pd.DataFrame) -> Dict[str, float]:
    """Most frequent value per feature."""
    result = {}
    for col in df.columns:
        mode_result = df[col].mode()
        result[col] = float(mode_result.iloc[0]) if len(mode_result) > 0 else float(df[col].iloc[0])
    return result


def compute_zero_count(df: pd.DataFrame) -> Dict[str, int]:
    """Count of zero values per feature."""
    return {col: int((df[col] == 0).sum()) for col in df.columns}


def compute_null_count(df: pd.DataFrame) -> Dict[str, int]:
    """Count of NaN/null values per feature."""
    return {col: int(df[col].isna().sum()) for col in df.columns}


def compute_unique_count(df: pd.DataFrame) -> Dict[str, int]:
    """Number of distinct values per feature."""
    return {col: int(df[col].nunique()) for col in df.columns}


def compute_negative_count(df: pd.DataFrame) -> Dict[str, int]:
    """Count of negative values per feature."""
    return {col: int((df[col] < 0).sum()) for col in df.columns}


def compute_positive_count(df: pd.DataFrame) -> Dict[str, int]:
    """Count of strictly positive values per feature."""
    return {col: int((df[col] > 0).sum()) for col in df.columns}


def make_compute_percentiles(percentile_list: List[int]) -> Callable:
    """Factory that returns a percentiles function for the given list."""

    def compute_percentiles(df: pd.DataFrame) -> Dict[str, Dict[str, float]]:
        result = {}
        for col in df.columns:
            result[col] = {
                f"p{p}": float(df[col].quantile(p / 100.0))
                for p in percentile_list
            }
        return result

    compute_percentiles.__name__ = "compute_percentiles"
    return compute_percentiles


# Registry mapping stat name -> function
STAT_REGISTRY: Dict[str, Callable] = {
    "min": compute_min,
    "max": compute_max,
    "mean": compute_mean,
    "median": compute_median,
    "std": compute_std,
    "variance": compute_variance,
    "sum": compute_sum,
    "skewness": compute_skewness,
    "kurtosis": compute_kurtosis,
    "mode": compute_mode,
    "zero_count": compute_zero_count,
    "null_count": compute_null_count,
    "unique_count": compute_unique_count,
    "negative_count": compute_negative_count,
    "positive_count": compute_positive_count,
    # percentiles is handled specially via factory
}

ALL_STAT_NAMES = list(STAT_REGISTRY.keys()) + ["percentiles"]


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def load_data(s3_paths: str) -> pd.DataFrame:
    """Download and load parquet data from S3 paths (comma-separated)."""
    import boto3
    from urllib.parse import urlparse

    paths = [p.strip() for p in s3_paths.split(",") if p.strip()]
    logger.info(f"Loading data from {len(paths)} S3 path(s)")

    parquet_files: List[str] = []
    for path in paths:
        if path.rstrip("/").endswith(".parquet"):
            parquet_files.append(path)
        else:
            parsed = urlparse(path)
            bucket = parsed.netloc
            prefix = parsed.path.lstrip("/")
            if not prefix.endswith("/"):
                prefix += "/"
            s3_client = boto3.client("s3")
            paginator = s3_client.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
                for obj in page.get("Contents", []):
                    if obj["Key"].endswith(".parquet"):
                        parquet_files.append(f"s3://{bucket}/{obj['Key']}")

    if not parquet_files:
        raise FileNotFoundError(f"No .parquet files found in: {paths}")

    tmp_dir = Path("/tmp/input_parquet")
    tmp_dir.mkdir(parents=True, exist_ok=True)

    dfs = []
    for i, s3_file in enumerate(parquet_files):
        local_path = tmp_dir / f"part_{i}.parquet"
        download_from_s3(s3_file, str(local_path))
        dfs.append(pd.read_parquet(local_path))

    df = pd.concat(dfs, ignore_index=True)
    logger.info(f"Loaded {len(df):,} rows, {len(df.columns)} columns")
    return df


def _get_feature_columns(df: pd.DataFrame) -> List[str]:
    """Return feature columns (everything except id and label)."""
    return [c for c in df.columns if c not in ("id", "label")]


# ---------------------------------------------------------------------------
# Core statistics engine
# ---------------------------------------------------------------------------

def compute_statistics(
    df: pd.DataFrame,
    stat_names: List[str],
    percentile_list: List[int],
) -> Dict[str, Any]:
    """Compute requested statistics on a feature DataFrame.

    Args:
        df: DataFrame containing only numeric feature columns.
        stat_names: List of statistic names to compute.
        percentile_list: Which percentiles to compute (used when
            ``"percentiles"`` is in *stat_names*).

    Returns:
        ``{stat_name: {feature: value_or_dict}}``
    """
    stats: Dict[str, Any] = {}

    for name in stat_names:
        logger.info(f"  Computing {name}...")
        if name == "percentiles":
            fn = make_compute_percentiles(percentile_list)
        else:
            fn = STAT_REGISTRY.get(name)
            if fn is None:
                logger.warning(f"  Unknown statistic '{name}' -- skipping")
                continue
        try:
            stats[name] = fn(df)
        except Exception as exc:
            logger.error(f"  Error computing {name}: {exc}")
            stats[name] = {}

    return stats


def build_summary_dataframe(
    stats: Dict[str, Any],
    feature_cols: List[str],
) -> pd.DataFrame:
    """Pivot the stats dict into a one-row-per-feature DataFrame.

    Percentile columns are flattened to ``percentiles_p25``, etc.
    """
    rows = []
    for feat in feature_cols:
        row: Dict[str, Any] = {"feature": feat}
        for stat_name, stat_data in stats.items():
            val = stat_data.get(feat)
            if isinstance(val, dict):
                for sub_key, sub_val in val.items():
                    row[f"{stat_name}_{sub_key}"] = sub_val
            else:
                row[stat_name] = val
        rows.append(row)
    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
# Threshold computation (matches old pipeline)
# ---------------------------------------------------------------------------

def compute_thresholds(stats: Dict[str, Any]) -> Dict[str, Dict[str, float]]:
    """Compute robust min/max thresholds per stat (1st/99th percentile).

    This mirrors the old pipeline's threshold calculation.
    """
    min_thresholds: Dict[str, float] = {}
    max_thresholds: Dict[str, float] = {}

    for stat_name, stat_data in stats.items():
        if not isinstance(stat_data, dict):
            continue
        first_val = next(iter(stat_data.values()), None)
        if isinstance(first_val, dict):
            continue  # skip nested stats

        values = list(stat_data.values())
        if not values or all(v == 0 for v in values):
            min_thresholds[stat_name] = 0
            max_thresholds[stat_name] = 0
        else:
            arr = np.array(values, dtype=float)
            if "count" in stat_name:
                min_thresholds[stat_name] = 0
            else:
                min_thresholds[stat_name] = float(np.percentile(arr, 1))
            max_thresholds[stat_name] = float(np.percentile(arr, 99))

    return {"min_thresholds": min_thresholds, "max_thresholds": max_thresholds}


# ---------------------------------------------------------------------------
# Per-label processing
# ---------------------------------------------------------------------------

def process_label_group(
    df: pd.DataFrame,
    label_name: str,
    label_value: Optional[int],
    stat_names: List[str],
    percentile_list: List[int],
    output_dir: Path,
    output_formats: List[str],
) -> Dict[str, Any]:
    """Compute statistics for one label group and save outputs.

    Args:
        df: Full DataFrame (with label column).
        label_name: Human name (e.g. "clean", "all").
        label_value: Numeric label to filter on, or ``None`` for all rows.
        stat_names: Which statistics to compute.
        percentile_list: Which percentiles to include.
        output_dir: Where to write files.
        output_formats: List of formats: "json", "parquet", "csv".

    Returns:
        Summary dict for metadata.
    """
    logger.info(f"\n{'=' * 80}")
    logger.info(f"LABEL GROUP: {label_name.upper()}")
    logger.info(f"{'=' * 80}")

    if label_value is not None and "label" in df.columns:
        subset = df[df["label"] == label_value]
    else:
        subset = df

    logger.info(f"  Samples: {len(subset):,}")

    feature_cols = _get_feature_columns(subset)
    features_df = subset[feature_cols].select_dtypes(include=[np.number])
    logger.info(f"  Numeric features: {len(features_df.columns)}")

    stats = compute_statistics(features_df, stat_names, percentile_list)

    # Add metadata
    thresholds = compute_thresholds(stats)
    stats["_metadata"] = {
        "total": len(features_df),
        "num_features": len(features_df.columns),
        "label": label_name,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "stats_computed": stat_names,
        **thresholds,
    }

    # -- Write outputs --
    if "json" in output_formats:
        json_path = output_dir / f"basic_statistics_{label_name}.json"
        with open(json_path, "w") as f:
            json.dump(stats, f, indent=2)
        logger.info(f"  Saved JSON: {json_path.name}")

    summary_df = build_summary_dataframe(stats, list(features_df.columns))

    if "parquet" in output_formats:
        pq_path = output_dir / f"summary_{label_name}.parquet"
        summary_df.to_parquet(str(pq_path), index=False)
        logger.info(f"  Saved Parquet: {pq_path.name}")

    if "csv" in output_formats:
        csv_path = output_dir / f"summary_{label_name}.csv"
        summary_df.to_csv(str(csv_path), index=False)
        logger.info(f"  Saved CSV: {csv_path.name}")

    return {
        "label": label_name,
        "label_value": label_value,
        "samples": len(features_df),
        "features": len(features_df.columns),
        "stats_computed": stat_names,
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
    s3_input_data = config["s3_input_data"]
    stats_config = config["config"]

    stat_names: List[str] = stats_config.get("stats", ALL_STAT_NAMES)
    percentile_list: List[int] = stats_config.get("percentile_list", list(range(1, 100)))
    labels: Dict[str, int] = stats_config.get("labels", {})
    include_all: bool = stats_config.get("include_all", True)
    output_formats: List[str] = stats_config.get("output_formats", ["json", "parquet", "csv"])

    logger.info("=" * 80)
    logger.info("GENERATE STATISTICS")
    logger.info("=" * 80)
    logger.info(f"  Stats to compute: {stat_names}")
    logger.info(f"  Percentile list:  {len(percentile_list)} values")
    logger.info(f"  Labels:           {labels}")
    logger.info(f"  Include 'all':    {include_all}")
    logger.info(f"  Output formats:   {output_formats}")

    # -- Load data --
    df = load_data(",".join(s3_input_data))

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    run_summaries: List[Dict[str, Any]] = []

    # -- Per-label groups --
    for label_name, label_value in labels.items():
        summary = process_label_group(
            df, label_name, label_value,
            stat_names, percentile_list,
            output_dir, output_formats,
        )
        run_summaries.append(summary)

    # -- "all" group --
    if include_all:
        summary = process_label_group(
            df, "all", None,
            stat_names, percentile_list,
            output_dir, output_formats,
        )
        run_summaries.append(summary)

    # -- Run metadata --
    run_metadata = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "input_paths": s3_input_data,
        "config": stats_config,
        "groups": run_summaries,
    }
    meta_path = output_dir / "statistics_metadata.json"
    with open(meta_path, "w") as f:
        json.dump(run_metadata, f, indent=2, default=str)
    logger.info(f"\nSaved run metadata: {meta_path.name}")

    logger.info(f"\n{'=' * 80}")
    logger.info("STATISTICS GENERATION COMPLETE")
    logger.info(f"{'=' * 80}")
    logger.info(f"  Output dir: {output_dir}")
    logger.info(f"  Files: {[f.name for f in output_dir.glob('*')]}")
