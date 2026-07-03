"""
Generate Statistics Builder

Fluent builder for the ``generate_statistics.py`` processing script config.

Usage::

    config = (
        GenerateStatisticsBuilder()
        .s3_input_data("s3://bucket/features.parquet")
        .min().max().mean().median().std()
        .percentiles([25, 50, 75, 90, 95, 99])
        .label("clean", 0).label("malicious", 1)
        .build()
    )

    step = GenerateStatisticsStep(name="GenerateStats", config=config,
                                  s3_output="s3://bucket/statistics")

Shorthand for all stats::

    config = (
        GenerateStatisticsBuilder.all_stats()
        .s3_input_data("s3://bucket/features.parquet")
        .label("clean", 0).label("malicious", 1)
        .build()
    )
"""
from __future__ import annotations

from typing import Any, Dict, List, Union

from .base import ConfigBuilder


_LINEAR_STATS = [
    "min", "max", "mean", "median", "std", "variance", "sum",
    "skewness", "kurtosis", "mode",
    "zero_count", "null_count", "unique_count",
    "negative_count", "positive_count",
]


class GenerateStatisticsBuilder(ConfigBuilder):
    """Builder for ``generate_statistics.py`` script configuration."""

    def __init__(self) -> None:
        self._s3_input_data: List[str] = []
        self._stats: List[str] = []
        self._percentile_list: List[int] = []
        self._labels: Dict[str, int] = {}
        self._include_all: bool = True
        self._output_formats: List[str] = ["json", "parquet", "csv"]

    # ------------------------------------------------------------------
    # Convenience factory
    # ------------------------------------------------------------------

    @classmethod
    def all_stats(cls) -> GenerateStatisticsBuilder:
        """Return a builder pre-configured with every supported statistic."""
        builder = cls()
        builder._stats = list(_LINEAR_STATS)
        builder._percentile_list = list(range(1, 100))
        builder._stats.append("percentiles")
        return builder

    # ------------------------------------------------------------------
    # Data source
    # ------------------------------------------------------------------

    def s3_input_data(self, *paths: str) -> GenerateStatisticsBuilder:
        """Set S3 path(s) to input parquet files."""
        self._s3_input_data = list(paths)
        return self

    # ------------------------------------------------------------------
    # Linear statistics
    # ------------------------------------------------------------------

    def min(self) -> GenerateStatisticsBuilder:
        self._ensure_stat("min"); return self

    def max(self) -> GenerateStatisticsBuilder:
        self._ensure_stat("max"); return self

    def mean(self) -> GenerateStatisticsBuilder:
        self._ensure_stat("mean"); return self

    def median(self) -> GenerateStatisticsBuilder:
        self._ensure_stat("median"); return self

    def std(self) -> GenerateStatisticsBuilder:
        self._ensure_stat("std"); return self

    def variance(self) -> GenerateStatisticsBuilder:
        self._ensure_stat("variance"); return self

    def sum(self) -> GenerateStatisticsBuilder:
        self._ensure_stat("sum"); return self

    def skewness(self) -> GenerateStatisticsBuilder:
        self._ensure_stat("skewness"); return self

    def kurtosis(self) -> GenerateStatisticsBuilder:
        self._ensure_stat("kurtosis"); return self

    def mode(self) -> GenerateStatisticsBuilder:
        self._ensure_stat("mode"); return self

    def zero_count(self) -> GenerateStatisticsBuilder:
        self._ensure_stat("zero_count"); return self

    def null_count(self) -> GenerateStatisticsBuilder:
        self._ensure_stat("null_count"); return self

    def unique_count(self) -> GenerateStatisticsBuilder:
        self._ensure_stat("unique_count"); return self

    def negative_count(self) -> GenerateStatisticsBuilder:
        self._ensure_stat("negative_count"); return self

    def positive_count(self) -> GenerateStatisticsBuilder:
        self._ensure_stat("positive_count"); return self

    # ------------------------------------------------------------------
    # Nested statistics
    # ------------------------------------------------------------------

    def percentiles(self, values: List[int] = None) -> GenerateStatisticsBuilder:
        """Include percentile distribution (default p1–p99)."""
        self._ensure_stat("percentiles")
        self._percentile_list = values if values is not None else list(range(1, 100))
        return self

    # ------------------------------------------------------------------
    # Label groups
    # ------------------------------------------------------------------

    def label(self, name: str, value: int) -> GenerateStatisticsBuilder:
        """Add a label group to compute statistics for."""
        self._labels[name] = value
        return self

    def include_all(self, enabled: bool = True) -> GenerateStatisticsBuilder:
        """Also compute stats for the full (un-filtered) dataset (default *True*)."""
        self._include_all = enabled
        return self

    # ------------------------------------------------------------------
    # Output control
    # ------------------------------------------------------------------

    def output_formats(self, formats: List[str]) -> GenerateStatisticsBuilder:
        """Set which output formats to produce (``"json"``, ``"parquet"``, ``"csv"``)."""
        valid = {"json", "parquet", "csv"}
        for fmt in formats:
            if fmt not in valid:
                raise ValueError(f"Unknown output format '{fmt}'. Must be one of: {valid}")
        self._output_formats = list(formats)
        return self

    # ------------------------------------------------------------------
    # Build
    # ------------------------------------------------------------------

    def build(self) -> Dict[str, Any]:
        """Return the complete config dict for ``generate_statistics.py``."""
        inner: Dict[str, Any] = {
            "stats": list(self._stats),
            "labels": dict(self._labels),
            "include_all": self._include_all,
            "output_formats": list(self._output_formats),
        }
        if "percentiles" in self._stats:
            inner["percentile_list"] = list(self._percentile_list)

        return {
            "s3_input_data": list(self._s3_input_data),
            "config": inner,
        }

    def _ensure_stat(self, name: str) -> None:
        if name not in self._stats:
            self._stats.append(name)
