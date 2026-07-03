"""
Model Evaluation Script for SageMaker Pipeline

Loads a trained model (from :mod:`step.train_model`) and evaluates it on
the held-out test partition. Kept as its own step — separate from
training — so a model can be re-evaluated (different metrics, different
plots) without paying to re-train it, mirroring how
:mod:`step.shap_explainability` and :mod:`step.onnx_export` are separate
post-training steps.

Reproduces the exact same test partition as :mod:`step.hp_tuning` /
:mod:`step.train_model` by re-running the identical deterministic split
(same ``test_size``/``val_size``/``random_state`` over the same input
data) — no separate split artifact needs to be passed around.
"""
from __future__ import annotations

import json
import logging
import pickle
from pathlib import Path

from common.s3 import download_from_s3
from step.train_model.data import load_data, prepare_data
from step.train_model.evaluation import evaluate_model
from step.train_model.plots import plot_confusion_matrix, plot_soft_label_diagnostics


def _load_model(s3_model_dir: str):
    """Download model.pkl from the training step's output directory."""
    tmp = Path("/tmp/eval_model")
    tmp.mkdir(parents=True, exist_ok=True)

    pkl_path = s3_model_dir.rstrip("/") + "/model/model.pkl"
    local_pkl = tmp / "model.pkl"
    download_from_s3(pkl_path, str(local_pkl))

    with open(local_pkl, "rb") as f:
        return pickle.load(f)


def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
    s3_model_dir = config["s3_model_dir"]
    s3_input_data = config["s3_input_data"]
    model_type = config.get("model_type", "xgboost")
    label_type = config.get("label_type", "binary")
    test_size = config.get("test_size", 0.2)
    val_size = config.get("val_size", 0.1)
    random_state = config.get("random_state", 42)

    logger.info("=" * 80)
    logger.info(f"EVAL MODEL: {model_type} (label_type={label_type})")
    logger.info(f"  Model dir: {s3_model_dir}")
    logger.info("=" * 80)

    model = _load_model(s3_model_dir)

    df = load_data(",".join(s3_input_data))
    X_train, X_val, X_test, y_train, y_val, y_test, feature_names = prepare_data(
        df, test_size, val_size, random_state, label_type,
    )

    logger.info(f"Evaluating on held-out test partition: {len(X_test):,} samples")

    test_results = evaluate_model(model, X_test, y_test, model_type, label_type)

    out = Path(output_dir)
    metrics_dir = out / "metrics"
    plots_dir = out / "plots"
    metrics_dir.mkdir(parents=True, exist_ok=True)
    plots_dir.mkdir(parents=True, exist_ok=True)

    with open(metrics_dir / "test_results.json", 'w') as f:
        json.dump(test_results, f, indent=2)
    logger.info("Saved test_results.json")

    if label_type == "soft":
        plot_soft_label_diagnostics(test_results, plots_dir)
    else:
        plot_confusion_matrix(test_results, plots_dir)

    logger.info("=" * 80)
    logger.info(f"Eval complete. Metrics: {json.dumps(test_results['metrics'], indent=2)}")
    logger.info("=" * 80)
