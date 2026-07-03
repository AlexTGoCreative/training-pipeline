"""
Eval Model Builder

Fluent builder for the ``eval_model.py`` processing script config.
Evaluates a trained model (from :class:`~training_pipeline.builders.TrainModelBuilder`)
on the held-out test partition, independent of training — so re-evaluating
doesn't require re-training.

Usage::

    config = (
        EvalModelBuilder()
        .s3_model_dir("s3://bucket/train_model_output/")
        .s3_input_data("s3://bucket/features/")
        .model_type("xgboost")
        .label_type("binary")
        .build()
    )

    step = EvalModelStep(name="EvalModel", config=config,
                          s3_output="s3://bucket/output")
"""
from __future__ import annotations

from typing import List

from .base import ConfigBuilder


class EvalModelBuilder(ConfigBuilder):
    """Builder for ``eval_model.py`` script configuration."""

    def __init__(self) -> None:
        self._s3_model_dir: str = ""
        self._s3_input_data: List[str] = []
        self._model_type: str = "xgboost"
        self._label_type: str = "binary"
        self._test_size: float = 0.2
        self._val_size: float = 0.1
        self._random_state: int = 42

    # ------------------------------------------------------------------
    # Data sources
    # ------------------------------------------------------------------

    def s3_model_dir(self, path: str) -> EvalModelBuilder:
        """S3 path to the TrainModel step's output directory."""
        self._s3_model_dir = path
        return self

    def s3_input_data(self, *paths: str) -> EvalModelBuilder:
        """S3 path(s) to input parquet files (must match training's)."""
        self._s3_input_data = list(paths)
        return self

    # ------------------------------------------------------------------
    # Model configuration
    # ------------------------------------------------------------------

    def model_type(self, value: str) -> EvalModelBuilder:
        """Model type — must match the trained model's."""
        self._model_type = value
        return self

    def label_type(self, value: str) -> EvalModelBuilder:
        """Label type — must match the trained model's."""
        self._label_type = value
        return self

    def test_size(self, value: float) -> EvalModelBuilder:
        """Must match the value used during training so the exact same
        held-out test partition is reproduced deterministically."""
        self._test_size = value
        return self

    def val_size(self, value: float) -> EvalModelBuilder:
        """Must match the value used during training."""
        self._val_size = value
        return self

    def random_state(self, value: int) -> EvalModelBuilder:
        """Must match the value used during training."""
        self._random_state = value
        return self
