"""
Plot Statistics Builder

Fluent builder for the ``plot_statistics.py`` processing script config.

Usage::

    config = (
        PlotStatisticsBuilder.all_plots()
        .s3_input_stats("s3://bucket/generate_statistics/output/")
        .build()
    )

    step = PlotStatisticsStep(name="PlotStatistics", config=config,
                              s3_output="s3://bucket/output")
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .base import ConfigBuilder


_DEFAULT_DPI = 150
_DEFAULT_FIGURE_SIZE = [16, 8]


class PlotStatisticsBuilder(ConfigBuilder):
    """Builder for ``plot_statistics.py`` script configuration."""

    def __init__(self) -> None:
        self._s3_input_stats: str = ""
        self._plots: Dict[str, Dict[str, Any]] = {}
        self._stat_filter: List[str] = []
        self._dpi: int = _DEFAULT_DPI
        self._figure_size: List[int] = list(_DEFAULT_FIGURE_SIZE)
        self._feature_names_path: Optional[str] = None

    # ------------------------------------------------------------------
    # Convenience factory
    # ------------------------------------------------------------------

    @classmethod
    def all_plots(cls) -> PlotStatisticsBuilder:
        """Pre-configured with every built-in plot type."""
        builder = cls()
        builder._plots = {
            "bar_chart": {"top_n": 50},
            "heatmap": {"max_features": 50, "cmap": "plasma"},
            "percentile_curves": {"max_features": 50},
        }
        return builder

    # ------------------------------------------------------------------
    # Data source
    # ------------------------------------------------------------------

    def s3_input_stats(self, path: str) -> PlotStatisticsBuilder:
        """S3 path (prefix) containing ``basic_statistics_*.json`` files."""
        self._s3_input_stats = path
        return self

    # ------------------------------------------------------------------
    # Plot types
    # ------------------------------------------------------------------

    def bar_chart(
        self,
        top_n: int = 50,
        dpi: Optional[int] = None,
        figure_size: Optional[List[int]] = None,
    ) -> PlotStatisticsBuilder:
        """Enable bar-chart generation for linear statistics."""
        opts: Dict[str, Any] = {"top_n": top_n}
        if dpi is not None:
            opts["dpi"] = dpi
        if figure_size is not None:
            opts["figure_size"] = figure_size
        self._plots["bar_chart"] = opts
        return self

    def heatmap(
        self,
        max_features: int = 50,
        cmap: str = "plasma",
        dpi: Optional[int] = None,
    ) -> PlotStatisticsBuilder:
        """Enable heatmap generation for nested statistics."""
        opts: Dict[str, Any] = {"max_features": max_features, "cmap": cmap}
        if dpi is not None:
            opts["dpi"] = dpi
        self._plots["heatmap"] = opts
        return self

    def percentile_curves(
        self,
        max_features: int = 50,
        dpi: Optional[int] = None,
        figure_size: Optional[List[int]] = None,
    ) -> PlotStatisticsBuilder:
        """Enable percentile-curve line plots."""
        opts: Dict[str, Any] = {"max_features": max_features}
        if dpi is not None:
            opts["dpi"] = dpi
        if figure_size is not None:
            opts["figure_size"] = figure_size
        self._plots["percentile_curves"] = opts
        return self

    def custom_plot(self, name: str, **options: Any) -> PlotStatisticsBuilder:
        """Register a custom plot type by name."""
        self._plots[name] = dict(options)
        return self

    def remove_plot(self, name: str) -> PlotStatisticsBuilder:
        """Remove a previously enabled plot type."""
        self._plots.pop(name, None)
        return self

    # ------------------------------------------------------------------
    # Filters & defaults
    # ------------------------------------------------------------------

    def for_stats(self, stat_names: List[str]) -> PlotStatisticsBuilder:
        """Restrict plotting to specific statistic names."""
        self._stat_filter = list(stat_names)
        return self

    def dpi(self, value: int) -> PlotStatisticsBuilder:
        """Set the default DPI for all plot types."""
        self._dpi = value
        return self

    def figure_size(self, width: int = 16, height: int = 8) -> PlotStatisticsBuilder:
        """Set the default figure size ``[width, height]`` in inches."""
        self._figure_size = [width, height]
        return self

    def feature_names(self, path: str) -> PlotStatisticsBuilder:
        """Path (S3 or local) to a feature-names JSON mapping file."""
        self._feature_names_path = path
        return self

    # ------------------------------------------------------------------
    # Build
    # ------------------------------------------------------------------

    def build(self) -> Dict[str, Any]:
        """Return the complete config dict for ``plot_statistics.py``."""
        inner: Dict[str, Any] = {
            "plots": dict(self._plots),
            "defaults": {
                "dpi": self._dpi,
                "figure_size": list(self._figure_size),
            },
        }
        if self._stat_filter:
            inner["stat_filter"] = list(self._stat_filter)
        if self._feature_names_path:
            inner["feature_names_path"] = self._feature_names_path

        return {
            "s3_input_stats": self._s3_input_stats,
            "config": inner,
        }


