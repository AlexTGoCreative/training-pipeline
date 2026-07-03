"""
Model Comparison Builder

Fluent builder for the ``model_comparison.py`` processing script config.

Usage::

    config = (
        ModelComparisonBuilder()
        .s3_metrics_a("s3://bucket/inference_a/")
        .s3_metrics_b("s3://bucket/inference_b/")
        .metric("f1")
        .minimum_delta(0.01)
        .build()
    )

    step = ModelComparisonStep(name="ABComparison", config=config,
                               s3_output="s3://bucket/output")
"""
from __future__ import annotations

from typing import Any, Dict, List

from .base import SnapinBuilder


class ModelComparisonBuilder(SnapinBuilder):
    """Builder for ``model_comparison.py`` script configuration."""

    def __init__(self) -> None:
        self._s3_metrics_a: str = ""
        self._s3_metrics_b: str = ""
        self._metric_name: str = "f1"
        self._minimum_delta: float = 0.0
        self._compare_metrics: List[str] = [
            "accuracy", "f1", "precision", "recall", "roc_auc",
        ]

    # ------------------------------------------------------------------
    # Data sources
    # ------------------------------------------------------------------

    def s3_metrics_a(self, path: str) -> ModelComparisonBuilder:
        """S3 path to model A (champion) inference output."""
        self._s3_metrics_a = path
        return self

    def s3_metrics_b(self, path: str) -> ModelComparisonBuilder:
        """S3 path to model B (challenger) inference output."""
        self._s3_metrics_b = path
        return self

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------

    def metric(self, name: str) -> ModelComparisonBuilder:
        """Primary metric used to decide the winner (default ``"f1"``)."""
        self._metric_name = name
        return self

    def minimum_delta(self, value: float) -> ModelComparisonBuilder:
        """Minimum improvement B needs over A to win (default ``0.0``)."""
        self._minimum_delta = value
        return self

    def compare_metrics(self, metrics: List[str]) -> ModelComparisonBuilder:
        """Metrics shown in the side-by-side report."""
        self._compare_metrics = list(metrics)
        return self

    # ------------------------------------------------------------------
    # Build
    # ------------------------------------------------------------------

    def build(self) -> Dict[str, Any]:
        """Return the complete config dict for ``model_comparison.py``."""
        return {
            "s3_metrics_a": self._s3_metrics_a,
            "s3_metrics_b": self._s3_metrics_b,
            "config": {
                "metric_name": self._metric_name,
                "minimum_delta": self._minimum_delta,
                "compare_metrics": list(self._compare_metrics),
            },
        }
