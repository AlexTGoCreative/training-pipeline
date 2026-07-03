"""
HP Tuning Warm Start Builder

Fluent builder for the ``hp_tuning_warm_start.py`` processing script
config. Resumes the Optuna study produced by an upstream
:class:`~training_pipeline.builders.HPTuningBuilder` step: enqueues its
best params as the next trial, then runs additional trials on top of the
same study to refine around that point.

Usage::

    config = (
        HPTuningWarmStartBuilder()
        .s3_study_dir("s3://bucket/hp_tuning_output/")
        .s3_input_data("s3://bucket/features/")
        .model_type("xgboost")
        .label_type("binary")
        .n_trials(10)
        .cv_folds(5)
        .build()
    )

    step = HPTuningWarmStartStep(name="HPTuningWarmStart", config=config,
                                  s3_output="s3://bucket/output")
"""
from __future__ import annotations

from typing import List

from .base import ConfigBuilder


class HPTuningWarmStartBuilder(ConfigBuilder):
    """Builder for ``hp_tuning_warm_start.py`` script configuration."""

    def __init__(self) -> None:
        self._s3_study_dir: str = ""
        self._s3_input_data: List[str] = []
        self._model_type: str = "xgboost"
        self._label_type: str = "binary"
        self._n_trials: int = 10
        self._cv_folds: int = 5
        self._test_size: float = 0.2
        self._val_size: float = 0.1
        self._random_state: int = 42

    # ------------------------------------------------------------------
    # Data sources
    # ------------------------------------------------------------------

    def s3_study_dir(self, path: str) -> HPTuningWarmStartBuilder:
        """S3 path to the upstream HPTuning step's output directory
        (containing ``study.pkl`` and ``best_params.json``)."""
        self._s3_study_dir = path
        return self

    def s3_input_data(self, *paths: str) -> HPTuningWarmStartBuilder:
        """S3 path(s) to input parquet files (must match the HPTuning step's)."""
        self._s3_input_data = list(paths)
        return self

    # ------------------------------------------------------------------
    # Model / search configuration
    # ------------------------------------------------------------------

    def model_type(self, value: str) -> HPTuningWarmStartBuilder:
        """Model type — must match the upstream HPTuning step's."""
        self._model_type = value
        return self

    def label_type(self, value: str) -> HPTuningWarmStartBuilder:
        """Label type — must match the upstream HPTuning step's."""
        self._label_type = value
        return self

    def n_trials(self, value: int) -> HPTuningWarmStartBuilder:
        """Number of additional trials to run on top of the warm-started
        study (default 10)."""
        self._n_trials = value
        return self

    def cv_folds(self, value: int) -> HPTuningWarmStartBuilder:
        """Number of cross-validation folds (default 5). Must match the
        upstream HPTuning step's for a fair comparison across trials."""
        self._cv_folds = value
        return self

    def test_size(self, value: float) -> HPTuningWarmStartBuilder:
        """Must match the value used everywhere else in this pipeline run."""
        self._test_size = value
        return self

    def val_size(self, value: float) -> HPTuningWarmStartBuilder:
        """Must match the value used everywhere else in this pipeline run."""
        self._val_size = value
        return self

    def random_state(self, value: int) -> HPTuningWarmStartBuilder:
        """Must match the value used everywhere else in this pipeline run."""
        self._random_state = value
        return self
