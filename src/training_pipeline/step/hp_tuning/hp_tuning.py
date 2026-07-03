"""
Hyperparameter Tuning Script for SageMaker Pipeline

Runs a fresh Optuna study (TPE sampler, cross-validated objective) to find
good hyperparameters for a tree-ensemble model. Produces ``best_params.json``,
``tuning_history.json``, and a pickled ``study.pkl`` — the latter lets
:mod:`step.hp_tuning_warm_start` resume the same study for further
refinement instead of starting from scratch.

This step never trains a final model and never touches the held-out test
set — that happens in :mod:`step.train_model` and :mod:`step.eval_model`
respectively.
"""
from __future__ import annotations

import json
import logging
import pickle
from pathlib import Path

from step.train_model.data import load_data, prepare_data
from step.train_model.tuning import tune_hyperparameters
from step.train_model.serialization import make_json_serializable
from step.train_model.plots import plot_optimization_history

logger = logging.getLogger(__name__)


def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
    s3_input_data = config["s3_input_data"]
    model_type = config.get("model_type", "xgboost")
    label_type = config.get("label_type", "binary")
    n_trials = config.get("n_trials", 50)
    cv_folds = config.get("cv_folds", 5)
    test_size = config.get("test_size", 0.2)
    val_size = config.get("val_size", 0.1)
    random_state = config.get("random_state", 42)

    logger.info("=" * 80)
    logger.info(f"HP TUNING: {model_type} (label_type={label_type}, n_trials={n_trials}, cv_folds={cv_folds})")
    logger.info("=" * 80)

    df = load_data(",".join(s3_input_data))

    X_train, X_val, X_test, y_train, y_val, y_test, feature_names = prepare_data(
        df, test_size, val_size, random_state, label_type,
    )

    best_params, tuning_history, study = tune_hyperparameters(
        X_train, y_train, model_type, n_trials, cv_folds, random_state, label_type,
    )

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    serializable_params = make_json_serializable(best_params)
    serializable_params['model_type'] = model_type

    with open(out / "best_params.json", 'w') as f:
        json.dump(serializable_params, f, indent=2)

    with open(out / "tuning_history.json", 'w') as f:
        json.dump(tuning_history, f, indent=2)

    with open(out / "study.pkl", 'wb') as f:
        pickle.dump(study, f)

    plots_dir = out / "plots"
    plots_dir.mkdir(parents=True, exist_ok=True)
    plot_optimization_history(study, plots_dir)

    logger.info("=" * 80)
    logger.info(f"HP tuning complete. Best score: {tuning_history['best_score']:.4f} "
                f"(trial {tuning_history['best_trial']})")
    logger.info("=" * 80)
