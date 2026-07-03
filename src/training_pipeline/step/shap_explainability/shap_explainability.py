"""SHAP explainability for SageMaker Pipeline."""
from __future__ import annotations

import json
import logging
import pickle
from pathlib import Path
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

import numpy as np
import pandas as pd

from common.s3 import download_from_s3

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data & model loading
# ---------------------------------------------------------------------------

def load_parquet_data(s3_paths: str) -> pd.DataFrame:
    """Download and load parquet files from comma-separated S3 paths."""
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
            s3 = boto3.client("s3")
            paginator = s3.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
                for obj in page.get("Contents", []):
                    if obj["Key"].endswith(".parquet"):
                        parquet_files.append(f"s3://{bucket}/{obj['Key']}")

    if not parquet_files:
        raise FileNotFoundError(f"No .parquet files found in: {paths}")

    tmp = Path("/tmp/input_parquet")
    tmp.mkdir(parents=True, exist_ok=True)
    dfs = []
    for i, f in enumerate(parquet_files):
        local = tmp / f"part_{i}.parquet"
        download_from_s3(f, str(local))
        dfs.append(pd.read_parquet(local))

    df = pd.concat(dfs, ignore_index=True)
    logger.info(f"Loaded {len(df):,} rows, {len(df.columns)} columns")
    return df


def load_model(s3_model_dir: str):
    """Download model.pkl from the training step's output directory."""
    tmp = Path("/tmp/model")
    tmp.mkdir(parents=True, exist_ok=True)

    pkl_path = s3_model_dir.rstrip("/") + "/model/model.pkl"
    local_pkl = tmp / "model.pkl"
    logger.info(f"Downloading model from {pkl_path}")
    download_from_s3(pkl_path, str(local_pkl))

    with open(local_pkl, "rb") as f:
        model = pickle.load(f)

    logger.info(f"Model loaded: {type(model).__name__}")
    return model


def _get_feature_columns(df: pd.DataFrame) -> List[str]:
    return [c for c in df.columns if c not in ("id", "label")]


# ---------------------------------------------------------------------------
# SHAP computation
# ---------------------------------------------------------------------------

def compute_shap_values(
    model,
    X: np.ndarray,
    feature_names: List[str],
    sample_size: int,
) -> np.ndarray:
    """Compute SHAP values using TreeExplainer with optional sampling."""
    import shap

    if X.shape[0] > sample_size:
        logger.info(f"Sampling {sample_size} of {X.shape[0]} rows for SHAP")
        rng = np.random.RandomState(42)
        idx = rng.choice(X.shape[0], sample_size, replace=False)
        X_sample = X[idx]
    else:
        X_sample = X
        logger.info(f"Using all {X.shape[0]} rows for SHAP")

    logger.info("Computing SHAP values (TreeExplainer)...")
    explainer = shap.TreeExplainer(model)
    shap_values = explainer.shap_values(X_sample)

    # For binary classifiers shap may return a list [class0, class1]
    if isinstance(shap_values, list):
        shap_values = shap_values[1]  # positive-class explanations

    logger.info(f"SHAP values shape: {shap_values.shape}")
    return shap_values, X_sample


# ---------------------------------------------------------------------------
# XGBoost-specific feature importance
# ---------------------------------------------------------------------------

def _xgboost_feature_importance(
    model,
    feature_names: List[str],
    output_dir: Path,
    top_k: int,
    dpi: int,
) -> None:
    """Generate weight/gain/cover importance (XGBoost Booster only)."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import seaborn as sns

    try:
        get_score = getattr(model, "get_score", None)
        if get_score is None:
            logger.info("Model has no get_score() -- skipping XGBoost importance")
            return
    except Exception:
        return

    for imp_type in ("weight", "gain", "cover"):
        importance = get_score(importance_type=imp_type)
        if not importance:
            continue

        pairs = sorted(importance.items(), key=lambda x: x[1], reverse=True)
        keys = []
        vals = []
        for k, v in pairs:
            idx = int(k.replace("f", "")) if k.startswith("f") and k[1:].isdigit() else None
            name = feature_names[idx] if idx is not None and idx < len(feature_names) else k
            keys.append(name)
            vals.append(v)

        imp_df = pd.DataFrame({"feature": keys, imp_type: vals})
        imp_df.to_csv(output_dir / f"feature_importance_{imp_type}.csv", index=False)

        plot_keys = keys[:top_k]
        plot_vals = vals[:top_k]
        plt.figure(figsize=(10, max(6, len(plot_keys) // 3)))
        sns.barplot(x=plot_vals, y=plot_keys, orient="h", palette="viridis")
        plt.xlabel(f"Importance ({imp_type})")
        plt.title(f"Top {top_k} Feature Importances (by {imp_type})")
        plt.tight_layout()
        plt.savefig(output_dir / f"feature_importance_{imp_type}.png", dpi=dpi)
        plt.close()
        logger.info(f"  Saved feature_importance_{imp_type} CSV + PNG")


# ---------------------------------------------------------------------------
# SHAP plots
# ---------------------------------------------------------------------------

def save_shap_outputs(
    shap_values: np.ndarray,
    X_sample: np.ndarray,
    feature_names: List[str],
    output_dir: Path,
    plots: Dict[str, Dict[str, Any]],
    dpi: int,
    max_display: int,
) -> None:
    """Save SHAP data files and configured plots."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    # -- Data files (always) --
    mean_abs = np.abs(shap_values).mean(axis=0)
    imp_df = pd.DataFrame({
        "feature": feature_names,
        "mean_abs_shap": mean_abs,
    }).sort_values("mean_abs_shap", ascending=False)
    imp_df.to_csv(output_dir / "shap_feature_importance.csv", index=False)
    logger.info(f"Saved shap_feature_importance.csv ({len(feature_names)} features)")

    shap_df = pd.DataFrame(shap_values, columns=feature_names)
    shap_df.to_parquet(output_dir / "shap_values.parquet", index=False)
    logger.info(f"Saved shap_values.parquet ({shap_values.shape[0]} samples)")

    # -- Plots --
    if "beeswarm" in plots:
        import shap as shap_lib
        logger.info(f"Generating beeswarm plot (top {max_display} features)...")
        plt.figure(figsize=(12, 8))
        shap_lib.summary_plot(
            shap_values, X_sample, show=False,
            max_display=max_display, feature_names=feature_names,
        )
        plt.savefig(output_dir / "shap_summary_beeswarm.png", bbox_inches="tight", dpi=dpi)
        plt.close()
        logger.info("  Saved shap_summary_beeswarm.png")

    if "bar" in plots:
        import shap as shap_lib
        logger.info(f"Generating SHAP bar plot (top {max_display} features)...")
        plt.figure(figsize=(12, 8))
        shap_lib.summary_plot(
            shap_values, X_sample, plot_type="bar", show=False,
            max_display=max_display, feature_names=feature_names,
        )
        plt.savefig(output_dir / "shap_summary_bar.png", bbox_inches="tight", dpi=dpi)
        plt.close()
        logger.info("  Saved shap_summary_bar.png")

    # Log top 10
    logger.info("\nTop 10 features by mean |SHAP|:")
    for _, row in imp_df.head(10).iterrows():
        logger.info(f"  {row['feature']}: {row['mean_abs_shap']:.6f}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
    s3_model_dir = config["s3_model_dir"]
    s3_input_data = config["s3_input_data"]
    shap_config = config["config"]

    sample_size: int = shap_config.get("sample_size", 1000)
    max_display: int = shap_config.get("max_display", 40)
    top_k: int = shap_config.get("top_k", 50)
    dpi: int = shap_config.get("dpi", 150)
    plots: Dict[str, Dict] = shap_config.get("plots", {"beeswarm": {}, "bar": {}})
    include_xgb_importance: bool = shap_config.get("include_xgb_importance", True)

    logger.info("=" * 60)
    logger.info("SHAP EXPLAINABILITY")
    logger.info("=" * 60)
    logger.info(f"  Model dir:     {s3_model_dir}")
    logger.info(f"  Input data:    {s3_input_data}")
    logger.info(f"  Sample size:   {sample_size}")
    logger.info(f"  Max display:   {max_display}")
    logger.info(f"  Top K:         {top_k}")
    logger.info(f"  Plots:         {list(plots.keys())}")
    logger.info(f"  XGB importance: {include_xgb_importance}")

    # -- Load model & data --
    model = load_model(s3_model_dir)
    df = load_parquet_data(",".join(s3_input_data))

    feature_cols = _get_feature_columns(df)
    X = df[feature_cols].select_dtypes(include=[np.number]).values
    feature_names = [c for c in feature_cols if c in df.select_dtypes(include=[np.number]).columns]

    logger.info(f"Features: {len(feature_names)}, Samples: {X.shape[0]}")

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # -- SHAP --
    shap_values, X_sample = compute_shap_values(model, X, feature_names, sample_size)

    save_shap_outputs(
        shap_values, X_sample, feature_names,
        output_dir, plots, dpi, max_display,
    )

    # -- XGBoost native importance --
    if include_xgb_importance:
        _xgboost_feature_importance(model, feature_names, output_dir, top_k, dpi)

    # -- Metadata --
    meta = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "model_dir": s3_model_dir,
        "input_data": s3_input_data,
        "model_type": type(model).__name__,
        "total_samples": int(df.shape[0]),
        "shap_samples": int(X_sample.shape[0]),
        "num_features": len(feature_names),
        "config": config,
    }
    with open(output_dir / "shap_metadata.json", "w") as f:
        json.dump(meta, f, indent=2)
    logger.info("Saved shap_metadata.json")

    logger.info(f"\n{'=' * 60}")
    logger.info("SHAP EXPLAINABILITY COMPLETE")
    logger.info(f"{'=' * 60}")
