"""
SHAP Explainability Builder

Fluent builder for the ``shap_explainability.py`` processing script config.

Usage::

    config = (
        ShapExplainabilityBuilder.default()
        .s3_model_dir("s3://bucket/train_output/")
        .s3_input_data("s3://bucket/filtered_features/")
        .build()
    )

    step = ShapExplainabilityStep(name="ShapExplainability", config=config,
                                  s3_output="s3://bucket/output")
"""
from __future__ import annotations

from typing import Any, Dict, List, Union

from .base import SnapinBuilder


class ShapExplainabilityBuilder(SnapinBuilder):
    """Builder for ``shap_explainability.py`` script configuration."""

    def __init__(self) -> None:
        self._s3_model_dir: str = ""
        self._s3_input_data: List[str] = []
        self._sample_size: int = 1000
        self._max_display: int = 40
        self._top_k: int = 50
        self._dpi: int = 150
        self._plots: Dict[str, Dict[str, Any]] = {}
        self._include_xgb_importance: bool = True

    # ------------------------------------------------------------------
    # Convenience factory
    # ------------------------------------------------------------------

    @classmethod
    def default(cls) -> ShapExplainabilityBuilder:
        """Return a builder with all outputs enabled (matches old pipeline)."""
        builder = cls()
        builder._plots = {"beeswarm": {}, "bar": {}}
        builder._include_xgb_importance = True
        return builder

    # ------------------------------------------------------------------
    # Data sources
    # ------------------------------------------------------------------

    def s3_model_dir(self, path: str) -> ShapExplainabilityBuilder:
        """S3 path to the training step output directory."""
        self._s3_model_dir = path
        return self

    def s3_input_data(self, *paths: str) -> ShapExplainabilityBuilder:
        """S3 path(s) to parquet data to explain."""
        self._s3_input_data = list(paths)
        return self

    # ------------------------------------------------------------------
    # Sampling & display
    # ------------------------------------------------------------------

    def sample_size(self, n: int) -> ShapExplainabilityBuilder:
        """Max rows used for SHAP computation (default 1000)."""
        self._sample_size = n
        return self

    def max_display(self, n: int) -> ShapExplainabilityBuilder:
        """Max features shown in SHAP summary plots (default 40)."""
        self._max_display = n
        return self

    def top_k(self, n: int) -> ShapExplainabilityBuilder:
        """Top K features in XGBoost importance plots (default 50)."""
        self._top_k = n
        return self

    def dpi(self, value: int) -> ShapExplainabilityBuilder:
        """Plot resolution in DPI (default 150)."""
        self._dpi = value
        return self

    # ------------------------------------------------------------------
    # Plot types
    # ------------------------------------------------------------------

    def beeswarm(self, **options: Any) -> ShapExplainabilityBuilder:
        """Enable SHAP beeswarm summary plot."""
        self._plots["beeswarm"] = dict(options)
        return self

    def bar(self, **options: Any) -> ShapExplainabilityBuilder:
        """Enable SHAP bar plot (mean |SHAP| per feature)."""
        self._plots["bar"] = dict(options)
        return self

    def remove_plot(self, name: str) -> ShapExplainabilityBuilder:
        """Remove a previously enabled plot type."""
        self._plots.pop(name, None)
        return self

    # ------------------------------------------------------------------
    # XGBoost importance
    # ------------------------------------------------------------------

    def xgb_importance(self, enabled: bool = True) -> ShapExplainabilityBuilder:
        """Enable/disable XGBoost native feature importance."""
        self._include_xgb_importance = enabled
        return self

    def no_xgb_importance(self) -> ShapExplainabilityBuilder:
        """Shorthand to disable XGBoost importance plots."""
        self._include_xgb_importance = False
        return self

    # ------------------------------------------------------------------
    # Build
    # ------------------------------------------------------------------

    def build(self) -> Dict[str, Any]:
        """Return the complete config dict for ``shap_explainability.py``."""
        return {
            "s3_model_dir": self._s3_model_dir,
            "s3_input_data": list(self._s3_input_data),
            "config": {
                "sample_size": self._sample_size,
                "max_display": self._max_display,
                "top_k": self._top_k,
                "dpi": self._dpi,
                "plots": dict(self._plots),
                "include_xgb_importance": self._include_xgb_importance,
            },
        }


