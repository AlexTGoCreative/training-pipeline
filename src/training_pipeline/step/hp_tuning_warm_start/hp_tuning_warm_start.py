"""
Hyperparameter Tuning Warm-Start Script for SageMaker Pipeline

Resumes the Optuna study produced by :mod:`step.hp_tuning`: enqueues the
prior best params as the next trial (so the study re-evaluates the known
good point before exploring further) and runs additional trials on top of
it. This refines the search around a promising region instead of paying
for a second cold-start search.

Produces the same three artifacts as :mod:`step.hp_tuning`
(``best_params.json``, ``tuning_history.json``, ``study.pkl``) so
:mod:`step.train_model` doesn't need to know whether its params came from
a plain or warm-started search.
"""
from __future__ import annotations

import json
import logging
import pickle
from pathlib import Path

from common.s3 import download_from_s3
from step.train_model.data import load_data, prepare_data
from step.train_model.tuning import continue_tuning
from step.train_model.serialization import make_json_serializable
from step.train_model.plots import plot_optimization_history

logger = logging.getLogger(__name__)


def _download_json(s3_path: str, local_path: Path) -> dict:
    download_from_s3(s3_path, str(local_path))
    with open(local_path) as f:
        return json.load(f)


def _download_pickle(s3_path: str, local_path: Path):
    download_from_s3(s3_path, str(local_path))
    with open(local_path, 'rb') as f:
        return pickle.load(f)


def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
    s3_study_dir = config["s3_study_dir"]
    s3_input_data = config["s3_input_data"]
    model_type = config.get("model_type", "xgboost")
    label_type = config.get("label_type", "binary")
    n_trials = config.get("n_trials", 20)
    cv_folds = config.get("cv_folds", 5)
    test_size = config.get("test_size", 0.2)
    val_size = config.get("val_size", 0.1)
    random_state = config.get("random_state", 42)

    logger.info("=" * 80)
    logger.info(f"HP TUNING WARM START: {model_type} (label_type={label_type}, "
                f"n_trials={n_trials}, cv_folds={cv_folds})")
    logger.info(f"  Prior study: {s3_study_dir}")
    logger.info("=" * 80)

    tmp = Path("/tmp/hp_tuning_warm_start")
    tmp.mkdir(parents=True, exist_ok=True)

    study_dir = s3_study_dir.rstrip("/")
    prior_best_params = _download_json(f"{study_dir}/best_params.json", tmp / "best_params.json")
    prior_best_params.pop("model_type", None)
    study = _download_pickle(f"{study_dir}/study.pkl", tmp / "study.pkl")

    df = load_data(",".join(s3_input_data))
    X_train, X_val, X_test, y_train, y_val, y_test, feature_names = prepare_data(
        df, test_size, val_size, random_state, label_type,
    )

    best_params, tuning_history, study = continue_tuning(
        study, prior_best_params, X_train, y_train,
        model_type, n_trials, cv_folds, random_state, label_type,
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
    logger.info(f"HP tuning warm start complete. Best score: {tuning_history['best_score']:.4f} "
                f"(trial {tuning_history['best_trial']} of {len(study.trials)} total)")
    logger.info("=" * 80)
