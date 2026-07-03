"""
Train Model Builder

Fluent builder for the ``train_model.py`` processing script config.
Trains a tree-ensemble classifier with hyperparameters tuned by Optuna.

Usage::

    config = (
        TrainModelBuilder()
        .s3_input_data("s3://bucket/features/")
        .model_type("xgboost")
        .label_type("soft")          # "binary", "multiclass", or "soft"
        .n_trials(100)
        .cv_folds(5)
        .build()
    )

    step = TrainModelStep(name="TrainXGB", config=config,
                          s3_output="s3://bucket/output")
"""
from __future__ import annotations

from typing import List

from .base import ConfigBuilder


class TrainModelBuilder(ConfigBuilder):
    """Builder for ``train_model.py`` script configuration."""

    def __init__(self) -> None:
        self._s3_input_data: List[str] = []
        self._model_type: str = "xgboost"
        self._label_type: str = "binary"
        self._n_trials: int = 50
        self._cv_folds: int = 5
        self._test_size: float = 0.2
        self._val_size: float = 0.1
        self._random_state: int = 42

    # ------------------------------------------------------------------
    # Data source
    # ------------------------------------------------------------------

    def s3_input_data(self, *paths: str) -> TrainModelBuilder:
        """S3 path(s) to input parquet files."""
        self._s3_input_data = list(paths)
        return self

    # ------------------------------------------------------------------
    # Model configuration
    # ------------------------------------------------------------------

    def model_type(self, value: str) -> TrainModelBuilder:
        """Model type: ``'xgboost'``, ``'random_forest'``, ``'extra_trees'``,
        ``'gradient_boosting'``, or any custom registered type."""
        self._model_type = value
        return self

    def label_type(self, value: str) -> TrainModelBuilder:
        """Label type: ``'binary'``, ``'multiclass'``, or ``'soft'``.

        Use ``'soft'`` when the label column contains continuous
        probabilities (0.0–1.0) instead of discrete class integers.
        Soft labels are only supported with XGBoost.
        """
        self._label_type = value
        return self

    def n_trials(self, value: int) -> TrainModelBuilder:
        """Number of hyperparameter tuning trials (default 50)."""
        self._n_trials = value
        return self

    def cv_folds(self, value: int) -> TrainModelBuilder:
        """Number of cross-validation folds (default 5)."""
        self._cv_folds = value
        return self

    def test_size(self, value: float) -> TrainModelBuilder:
        """Proportion of data for the test set (default 0.2)."""
        self._test_size = value
        return self

    def val_size(self, value: float) -> TrainModelBuilder:
        """Proportion of training data for the validation set (default 0.1)."""
        self._val_size = value
        return self

    def random_state(self, value: int) -> TrainModelBuilder:
        """Random seed for reproducibility (default 42)."""
        self._random_state = value
        return self
