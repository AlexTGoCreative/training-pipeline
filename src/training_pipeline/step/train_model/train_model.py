"""
Model Training Script for SageMaker Pipeline

Trains the final tree-ensemble model using hyperparameters produced by an
upstream :mod:`step.hp_tuning` / :mod:`step.hp_tuning_warm_start` step
(passed in via ``s3_params``). This step does **not** tune and does **not**
touch the held-out test set — evaluation happens in :mod:`step.eval_model`
so a model can be re-evaluated (or re-exported/re-explained) without
re-training.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

from common.s3 import download_from_s3
from step.train_model.data import load_data, prepare_data
from step.train_model.outputs import save_model_outputs
from step.train_model.models import get_model_config


def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
    s3_input_data = config["s3_input_data"]
    s3_params = config["s3_params"]
    model_type = config.get("model_type", "xgboost")
    label_type = config.get("label_type", "binary")
    test_size = config.get("test_size", 0.2)
    val_size = config.get("val_size", 0.1)
    random_state = config.get("random_state", 42)

    model_config = get_model_config(model_type)

    try:
        logger.info("=" * 80)
        logger.info(f"Training: {model_type} (label_type={label_type})")
        logger.info(f"  Params from: {s3_params}")
        logger.info("=" * 80)

        tmp = Path("/tmp/train_model_params")
        tmp.mkdir(parents=True, exist_ok=True)
        local_params = tmp / "best_params.json"
        download_from_s3(s3_params, str(local_params))
        with open(local_params) as f:
            params = json.load(f)
        params.pop("model_type", None)

        df = load_data(",".join(s3_input_data))

        X_train, X_val, X_test, y_train, y_val, y_test, feature_names = prepare_data(
            df, test_size, val_size, random_state, label_type,
        )

        model = model_config.train(X_train, y_train, X_val, y_val, params)

        save_model_outputs(model, model_type, params, feature_names, output_dir)

        logger.info("=" * 80)
        logger.info("Training completed successfully!")
        logger.info("=" * 80)

    except Exception as e:
        logger.error(f"Error during training: {e}", exc_info=True)
        raise
