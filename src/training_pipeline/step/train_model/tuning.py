"""Hyperparameter tuning with Optuna."""
import logging
from typing import Any, Callable, Dict, Optional, Tuple

import numpy as np
import optuna

from .models import get_model_config

logger = logging.getLogger(__name__)


def finalize_params(
    params: Dict[str, Any],
    model_type: str,
    label_type: str,
    random_state: int,
) -> Dict[str, Any]:
    """Re-add fixed params that Optuna doesn't track (objective, eval_metric, ...)."""
    params = dict(params)

    if model_type == 'xgboost':
        if label_type == "soft":
            params['objective'] = 'reg:squarederror'
            params['eval_metric'] = 'rmse'
        elif label_type == "binary":
            params['objective'] = 'binary:logistic'
            params['eval_metric'] = 'logloss'
        else:
            params['objective'] = 'multi:softmax'
            params['eval_metric'] = 'mlogloss'
        params['tree_method'] = 'hist'

    params['random_state'] = random_state
    return params


def build_objective(
    X_train: np.ndarray,
    y_train: np.ndarray,
    model_type: str,
    cv_folds: int,
    random_state: int,
    label_type: str,
) -> Callable[[optuna.Trial], float]:
    """Build the Optuna objective function shared by fresh and warm-start tuning."""
    config = get_model_config(model_type)

    def objective(trial: optuna.Trial) -> float:
        params = config.get_params(trial, random_state, label_type)
        return config.cv_score(X_train, y_train, params, cv_folds, random_state, label_type)

    return objective


def _study_summary(study: optuna.Study, best_params: Dict[str, Any]) -> Dict[str, Any]:
    return {
        'best_score': float(study.best_value),
        'best_trial': study.best_trial.number,
        'best_params': best_params,
        'all_trials': [
            {'number': t.number, 'score': t.value, 'params': t.params}
            for t in study.trials
        ],
    }


def tune_hyperparameters(
    X_train: np.ndarray,
    y_train: np.ndarray,
    model_type: str,
    n_trials: int,
    cv_folds: int,
    random_state: int,
    label_type: str = "binary",
) -> Tuple[Dict[str, Any], Dict[str, Any], optuna.Study]:
    """Run a fresh Optuna study from scratch."""
    logger.info(
        f"Starting hyperparameter tuning for {model_type} "
        f"with {n_trials} trials, {cv_folds}-fold CV (label_type={label_type})"
    )

    objective = build_objective(X_train, y_train, model_type, cv_folds, random_state, label_type)

    study = optuna.create_study(
        direction='maximize',
        sampler=optuna.samplers.TPESampler(seed=random_state),
    )
    study.optimize(objective, n_trials=n_trials, show_progress_bar=True)

    logger.info(f"Best trial: {study.best_trial.number}")
    logger.info(f"Best score: {study.best_value:.4f}")
    logger.info(f"Best parameters: {study.best_params}")

    best_params = finalize_params(study.best_params, model_type, label_type, random_state)
    tuning_history = _study_summary(study, best_params)

    return best_params, tuning_history, study


def continue_tuning(
    study: optuna.Study,
    seed_params: Optional[Dict[str, Any]],
    X_train: np.ndarray,
    y_train: np.ndarray,
    model_type: str,
    n_trials: int,
    cv_folds: int,
    random_state: int,
    label_type: str = "binary",
) -> Tuple[Dict[str, Any], Dict[str, Any], optuna.Study]:
    """Continue an existing Optuna study ("warm start").

    If *seed_params* is given, it is enqueued as the very next trial so the
    study re-evaluates the previously-found best point before exploring
    further — this is what makes it a *warm* start rather than a second
    independent search.
    """
    logger.info(
        f"Warm-starting study (already has {len(study.trials)} trial(s)) "
        f"with {n_trials} more trial(s) for {model_type} (label_type={label_type})"
    )

    if seed_params:
        # Only the Optuna-sampled keys belong in enqueue_trial — strip the
        # fixed keys finalize_params() adds back on (objective, etc.).
        enqueue = {k: v for k, v in seed_params.items()
                   if k not in ('objective', 'eval_metric', 'tree_method', 'random_state')}
        logger.info(f"Enqueuing prior best params as trial {len(study.trials)}: {enqueue}")
        study.enqueue_trial(enqueue)
        n_trials += 1  # the enqueued trial counts against the budget too

    objective = build_objective(X_train, y_train, model_type, cv_folds, random_state, label_type)
    study.optimize(objective, n_trials=n_trials, show_progress_bar=True)

    logger.info(f"Best trial after warm start: {study.best_trial.number}")
    logger.info(f"Best score after warm start: {study.best_value:.4f}")
    logger.info(f"Best parameters after warm start: {study.best_params}")

    best_params = finalize_params(study.best_params, model_type, label_type, random_state)
    tuning_history = _study_summary(study, best_params)
    if seed_params:
        tuning_history['warm_started_from'] = seed_params

    return best_params, tuning_history, study
