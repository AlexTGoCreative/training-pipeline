"""
Random Forest Model Training Script with Hyperparameter Tuning

Trains a tree-ensemble classifier with automated hyperparameter
optimization via Optuna.  Supports: xgboost, random_forest,
extra_trees, gradient_boosting.
"""
from __future__ import annotations

import logging
from pathlib import Path

from step.train_random_forest.data import load_data, prepare_data
from step.train_random_forest.tuning import tune_hyperparameters
from step.train_random_forest.evaluation import evaluate_model
from step.train_random_forest.outputs import save_outputs
from step.train_random_forest.models import SUPPORTED_MODELS, get_model_config


def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
    s3_input_data = config["s3_input_data"]
    model_type = config.get("model_type", "xgboost")
    label_type = config.get("label_type", "binary")
    n_trials = config.get("n_trials", 50)
    cv_folds = config.get("cv_folds", 5)
    test_size = config.get("test_size", 0.2)
    val_size = config.get("val_size", 0.1)
    random_state = config.get("random_state", 42)

    model_config = get_model_config(model_type)

    try:
        logger.info("=" * 80)
        logger.info(f"Training: {model_type} (label_type={label_type})")
        logger.info("=" * 80)

        df = load_data(",".join(s3_input_data))

        X_train, X_val, X_test, y_train, y_val, y_test, feature_names = prepare_data(
            df, test_size, val_size, random_state, label_type,
        )

        best_params, tuning_history, study = tune_hyperparameters(
            X_train, y_train, model_type,
            n_trials, cv_folds, random_state, label_type,
        )

        model = model_config.train(X_train, y_train, X_val, y_val, best_params)

        test_results = evaluate_model(model, X_test, y_test, model_type, label_type)

        save_outputs(
            model, model_type, best_params, tuning_history,
            test_results, feature_names, study, output_dir, label_type,
        )

        logger.info("=" * 80)
        logger.info("Training completed successfully!")
        logger.info("=" * 80)

    except Exception as e:
        logger.error(f"Error during training: {e}", exc_info=True)
        raise
