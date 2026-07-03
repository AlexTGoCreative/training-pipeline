"""Hyperparameter tuning with Optuna."""
import logging
from typing import Any, Dict, Tuple

import numpy as np
import optuna

from .models import get_model_config

logger = logging.getLogger(__name__)


def tune_hyperparameters(
    X_train: np.ndarray,
    y_train: np.ndarray,
    model_type: str,
    n_trials: int,
    cv_folds: int,
    random_state: int,
    label_type: str = "binary",
) -> Tuple[Dict[str, Any], Dict[str, Any], optuna.Study]:
    """Perform hyperparameter tuning using Optuna."""
    config = get_model_config(model_type)

    logger.info(
        f"Starting hyperparameter tuning for {model_type} "
        f"with {n_trials} trials, {cv_folds}-fold CV (label_type={label_type})"
    )

    def objective(trial: optuna.Trial) -> float:
        params = config.get_params(trial, random_state, label_type)
        return config.cv_score(X_train, y_train, params, cv_folds, random_state, label_type)

    study = optuna.create_study(
        direction='maximize',
        sampler=optuna.samplers.TPESampler(seed=random_state),
    )
    study.optimize(objective, n_trials=n_trials, show_progress_bar=True)

    logger.info(f"Best trial: {study.best_trial.number}")
    logger.info(f"Best score: {study.best_value:.4f}")
    logger.info(f"Best parameters: {study.best_params}")

    best_params = study.best_params.copy()

    # Re-add fixed params that Optuna doesn't track
    if model_type == 'xgboost':
        if label_type == "soft":
            best_params['objective'] = 'reg:squarederror'
            best_params['eval_metric'] = 'rmse'
        elif label_type == "binary":
            best_params['objective'] = 'binary:logistic'
            best_params['eval_metric'] = 'logloss'
        else:
            best_params['objective'] = 'multi:softmax'
            best_params['eval_metric'] = 'mlogloss'
        best_params['tree_method'] = 'hist'

    best_params['random_state'] = random_state

    tuning_history = {
        'best_score': float(study.best_value),
        'best_trial': study.best_trial.number,
        'best_params': best_params,
        'all_trials': [
            {'number': t.number, 'score': t.value, 'params': t.params}
            for t in study.trials
        ],
    }

    return best_params, tuning_history, study
