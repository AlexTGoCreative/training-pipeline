"""
HP Tuning Builder

Fluent builder for the ``hp_tuning.py`` processing script config. Runs a
fresh Optuna study (TPE sampler, cross-validated objective) and produces
``best_params.json`` / ``tuning_history.json`` / ``study.pkl`` — the latter
consumed by :class:`~training_pipeline.builders.HPTuningWarmStartBuilder`
to continue the search instead of starting cold.

Usage::

    config = (
        HPTuningBuilder()
        .s3_input_data("s3://bucket/features/")
        .model_type("xgboost")
        .label_type("binary")
        .n_trials(30)
        .cv_folds(5)
        .build()
    )

    step = HPTuningStep(name="HPTuning", config=config,
                         s3_output="s3://bucket/output")
"""
from __future__ import annotations

from typing import List

from .base import ConfigBuilder


class HPTuningBuilder(ConfigBuilder):
    """Builder for ``hp_tuning.py`` script configuration."""

    def __init__(self) -> None:
        self._s3_input_data: List[str] = []
        self._model_type: str = "xgboost"
        self._label_type: str = "binary"
        self._n_trials: int = 30
        self._cv_folds: int = 5
        self._test_size: float = 0.2
        self._val_size: float = 0.1
        self._random_state: int = 42

    # ------------------------------------------------------------------
    # Data source
    # ------------------------------------------------------------------

    def s3_input_data(self, *paths: str) -> HPTuningBuilder:
        """S3 path(s) to input parquet files."""
        self._s3_input_data = list(paths)
        return self

    # ------------------------------------------------------------------
    # Model / search configuration
    # ------------------------------------------------------------------

    def model_type(self, value: str) -> HPTuningBuilder:
        """Model type: ``'xgboost'``, ``'random_forest'``, ``'extra_trees'``,
        ``'gradient_boosting'``, or any custom registered type."""
        self._model_type = value
        return self

    def label_type(self, value: str) -> HPTuningBuilder:
        """Label type: ``'binary'``, ``'multiclass'``, or ``'soft'``."""
        self._label_type = value
        return self

    def n_trials(self, value: int) -> HPTuningBuilder:
        """Number of fresh Optuna trials to run (default 30)."""
        self._n_trials = value
        return self

    def cv_folds(self, value: int) -> HPTuningBuilder:
        """Number of cross-validation folds used by the tuning objective (default 5)."""
        self._cv_folds = value
        return self

    def test_size(self, value: float) -> HPTuningBuilder:
        """Proportion of data held out as the test set (default 0.2). Never
        used for tuning — reserved for :class:`EvalModelBuilder`. Must
        match the value used downstream so the same split is reproduced."""
        self._test_size = value
        return self

    def val_size(self, value: float) -> HPTuningBuilder:
        """Proportion of training data used for validation (default 0.1)."""
        self._val_size = value
        return self

    def random_state(self, value: int) -> HPTuningBuilder:
        """Random seed for reproducibility (default 42). Must match the
        value used by every downstream step so the same deterministic
        train/val/test split is reproduced everywhere."""
        self._random_state = value
        return self
