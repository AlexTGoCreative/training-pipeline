"""Generic model inference for SageMaker Pipeline."""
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
# Prediction
# ---------------------------------------------------------------------------

def run_inference(model, X: np.ndarray) -> tuple:
    """Run prediction, handling both XGBoost Booster and sklearn-style models."""
    import xgboost as xgb

    if isinstance(model, xgb.Booster):
        dmatrix = xgb.DMatrix(X)
        probabilities = model.predict(dmatrix)
        predictions = (probabilities > 0.5).astype(int)
    elif hasattr(model, "predict_proba"):
        probabilities = model.predict_proba(X)[:, 1]
        predictions = model.predict(X)
    elif hasattr(model, "predict"):
        raw = model.predict(X)
        if raw.dtype in (np.float32, np.float64) and raw.max() <= 1.0:
            probabilities = raw
            predictions = (raw > 0.5).astype(int)
        else:
            predictions = raw.astype(int)
            probabilities = raw.astype(float)
    else:
        raise TypeError(f"Model type {type(model).__name__} has no predict method")

    return predictions, probabilities


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def compute_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: np.ndarray,
    threshold: float = 0.5,
) -> Dict[str, Any]:
    """Compute classification metrics."""
    from sklearn.metrics import (
        accuracy_score, f1_score, precision_score, recall_score,
        roc_auc_score, confusion_matrix, classification_report,
    )

    metrics: Dict[str, Any] = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "threshold": threshold,
        "total_samples": int(len(y_true)),
        "positive_samples": int((y_true == 1).sum()),
        "negative_samples": int((y_true == 0).sum()),
    }

    try:
        if len(set(y_true)) >= 2:
            metrics["roc_auc"] = float(roc_auc_score(y_true, y_prob))
        else:
            metrics["roc_auc"] = None
            logger.warning("Only one class present -- roc_auc set to None")
    except ValueError as e:
        metrics["roc_auc"] = None
        logger.warning(f"ROC AUC not defined: {e}")

    cm = confusion_matrix(y_true, y_pred).tolist()
    metrics["confusion_matrix"] = cm

    report = classification_report(y_true, y_pred, output_dict=True, zero_division=0)
    metrics["per_class"] = {
        k: v for k, v in report.items()
        if k not in ("accuracy", "macro avg", "weighted avg")
    }
    metrics["macro_avg"] = report.get("macro avg", {})
    metrics["weighted_avg"] = report.get("weighted avg", {})

    return metrics


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
    s3_model_dir = config["s3_model_dir"]
    s3_input_data = config["s3_input_data"]
    inference_config = config["config"]

    threshold: float = inference_config.get("threshold", 0.5)
    output_csv: bool = inference_config.get("output_csv", False)
    output_confusion_matrix: bool = inference_config.get("output_confusion_matrix", True)
    model_name: str = inference_config.get("model_name", "model")

    logger.info("=" * 60)
    logger.info("MODEL INFERENCE")
    logger.info("=" * 60)
    logger.info(f"  Model dir:     {s3_model_dir}")
    logger.info(f"  Input data:    {s3_input_data}")
    logger.info(f"  Threshold:     {threshold}")
    logger.info(f"  Model name:    {model_name}")

    # -- Load --
    model = load_model(s3_model_dir)
    df = load_parquet_data(",".join(s3_input_data))

    feature_cols = _get_feature_columns(df)
    numeric_cols = [c for c in feature_cols if c in df.select_dtypes(include=[np.number]).columns]
    X = df[numeric_cols].values
    y_true = df["label"].values if "label" in df.columns else None

    logger.info(f"Features: {len(numeric_cols)}, Samples: {X.shape[0]}")

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # -- Predict --
    predictions, probabilities = run_inference(model, X)
    logger.info(f"Predictions complete: {len(predictions)} samples")

    # -- Save predictions --
    pred_df = pd.DataFrame({
        "id": df["id"].values if "id" in df.columns else range(len(predictions)),
        "prediction": predictions,
        "probability": probabilities,
    })
    if y_true is not None:
        pred_df["label"] = y_true

    pred_df.to_parquet(output_dir / "predictions.parquet", index=False)
    logger.info("Saved predictions.parquet")

    if output_csv:
        pred_df.to_csv(output_dir / "predictions.csv", index=False)
        logger.info("Saved predictions.csv")

    # -- Compute metrics (only if labels are available) --
    if y_true is not None:
        metrics = compute_metrics(y_true, predictions, probabilities, threshold)
        metrics["model_name"] = model_name
        metrics["model_type"] = type(model).__name__
        metrics["model_dir"] = s3_model_dir
        metrics["input_data"] = s3_input_data
        metrics["num_features"] = len(numeric_cols)
        metrics["generated_at"] = datetime.now(timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )

        with open(output_dir / "metrics.json", "w") as f:
            json.dump(metrics, f, indent=2)
        logger.info("Saved metrics.json")

        if output_confusion_matrix:
            cm = np.array(metrics["confusion_matrix"])
            cm_df = pd.DataFrame(cm)
            cm_df.to_csv(output_dir / "confusion_matrix.csv", index=False)
            logger.info("Saved confusion_matrix.csv")

        logger.info(f"\nResults for '{model_name}':")
        logger.info(f"  Accuracy:  {metrics['accuracy']:.4f}")
        logger.info(f"  F1:        {metrics['f1']:.4f}")
        logger.info(f"  Precision: {metrics['precision']:.4f}")
        logger.info(f"  Recall:    {metrics['recall']:.4f}")
        logger.info(f"  ROC AUC:   {metrics.get('roc_auc', 'N/A')}")
    else:
        logger.info("No 'label' column found -- metrics not computed (prediction-only mode)")

    logger.info(f"\n{'=' * 60}")
    logger.info("MODEL INFERENCE COMPLETE")
    logger.info(f"{'=' * 60}")
