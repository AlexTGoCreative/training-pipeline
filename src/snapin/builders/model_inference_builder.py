"""
Model Inference Builder

Fluent builder for the ``model_inference.py`` processing script config.

Usage::

    config = (
        ModelInferenceBuilder("model_a")
        .s3_model_dir("s3://bucket/train_output/")
        .s3_input_data("s3://bucket/filtered_features/")
        .threshold(0.5)
        .output_csv(True)
        .confusion_matrix(True)
        .build()
    )

    step = ModelInferenceStep(name="InferenceA", config=config,
                              s3_output="s3://bucket/output")
"""
from __future__ import annotations

from typing import Any, Dict, List, Union

from .base import SnapinBuilder


class ModelInferenceBuilder(SnapinBuilder):
    """Builder for ``model_inference.py`` script configuration."""

    def __init__(self, model_name: str = "model") -> None:
        self._model_name: str = model_name
        self._s3_model_dir: str = ""
        self._s3_input_data: List[str] = []
        self._threshold: float = 0.5
        self._output_csv: bool = False
        self._output_confusion_matrix: bool = True

    # ------------------------------------------------------------------
    # Data sources
    # ------------------------------------------------------------------

    def s3_model_dir(self, path: str) -> ModelInferenceBuilder:
        """S3 path to the training step output directory."""
        self._s3_model_dir = path
        return self

    def s3_input_data(self, *paths: str) -> ModelInferenceBuilder:
        """S3 path(s) to parquet data."""
        self._s3_input_data = list(paths)
        return self

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------

    def threshold(self, value: float) -> ModelInferenceBuilder:
        """Classification threshold for binary predictions (default 0.5)."""
        self._threshold = value
        return self

    def output_csv(self, enabled: bool = True) -> ModelInferenceBuilder:
        """Also save predictions as CSV (default *False*)."""
        self._output_csv = enabled
        return self

    def confusion_matrix(self, enabled: bool = True) -> ModelInferenceBuilder:
        """Save confusion matrix CSV (default *True*)."""
        self._output_confusion_matrix = enabled
        return self

    # ------------------------------------------------------------------
    # Build
    # ------------------------------------------------------------------

    def build(self) -> Dict[str, Any]:
        """Return the complete config dict for ``model_inference.py``."""
        return {
            "s3_model_dir": self._s3_model_dir,
            "s3_input_data": list(self._s3_input_data),
            "config": {
                "model_name": self._model_name,
                "threshold": self._threshold,
                "output_csv": self._output_csv,
                "output_confusion_matrix": self._output_confusion_matrix,
            },
        }
