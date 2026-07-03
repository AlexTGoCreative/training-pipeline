"""
Filter Features Builder

Fluent builder for the ``filter_features.py`` processing script config.

Usage::

    config = (
        FilterFeaturesBuilder()
        .s3_input_data("s3://bucket/features.parquet")
        .replace_inf()
        .replace_nan()
        .drop_duplicates()
        .drop_conflicting_labels()
        .drop_low_variance(threshold=0.0001)
        .drop_correlated(threshold=0.95)
        .select_k_best_mutual_info(k=0.8)
        .build()
    )

    step = FilterFeaturesStep(name="FilterFeatures", config=config,
                              s3_output="s3://bucket/output")
"""
from __future__ import annotations

from typing import Any, List, Dict, Union

from .base import ConfigBuilder


class FilterFeaturesBuilder(ConfigBuilder):
    """Builder for ``filter_features.py`` script configuration.

    Uses the same fluent, chainable pattern as the other builders in
    this package, targeting pandas DataFrames (CSV/Parquet) with
    ML-specific cleaning and feature-selection operations.
    """

    def __init__(self) -> None:
        self._s3_input_data: List[str] = []
        self._transformations: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Data source
    # ------------------------------------------------------------------

    def s3_input_data(self, *paths: str) -> FilterFeaturesBuilder:
        """Set S3 input path(s) to parquet files."""
        self._s3_input_data = list(paths)
        return self

    # ------------------------------------------------------------------
    # Row-level cleaning
    # ------------------------------------------------------------------

    def drop_duplicates(
        self,
        subset: List[str] = None,
        keep: str = "first",
    ) -> FilterFeaturesBuilder:
        """Remove duplicate rows based on feature columns."""
        cfg: Dict[str, Any] = {"transform": "drop_duplicates", "keep": keep}
        if subset is not None:
            cfg["subset"] = subset
        self._transformations.append(cfg)
        return self

    def drop_conflicting_labels(self) -> FilterFeaturesBuilder:
        """Remove rows with identical features but different labels."""
        self._transformations.append({"transform": "drop_conflicting_labels"})
        return self

    def drop_nan_rows(self, max_nan: int = 0) -> FilterFeaturesBuilder:
        """Remove rows where NaN count exceeds *max_nan*."""
        self._transformations.append({"transform": "drop_nan_rows", "max_nan": max_nan})
        return self

    # ------------------------------------------------------------------
    # Value cleaning
    # ------------------------------------------------------------------

    def replace_inf(self, value: float = 0) -> FilterFeaturesBuilder:
        """Replace inf / -inf values in feature columns."""
        self._transformations.append({"transform": "replace_inf", "value": value})
        return self

    def replace_nan(self, value: float = 0) -> FilterFeaturesBuilder:
        """Replace NaN values in feature columns."""
        self._transformations.append({"transform": "replace_nan", "value": value})
        return self

    def clip_values(
        self, min_value: float = -1e15, max_value: float = 1e15,
    ) -> FilterFeaturesBuilder:
        """Clip feature values to *[min_value, max_value]*."""
        self._transformations.append({
            "transform": "clip_values",
            "min_value": min_value,
            "max_value": max_value,
        })
        return self

    # ------------------------------------------------------------------
    # Column-level filtering
    # ------------------------------------------------------------------

    def drop_nan_columns(self, threshold: float = 0.5) -> FilterFeaturesBuilder:
        """Remove columns where NaN ratio exceeds *threshold*."""
        self._transformations.append({"transform": "drop_nan_columns", "threshold": threshold})
        return self

    def drop_low_variance(self, threshold: float = 0.00001) -> FilterFeaturesBuilder:
        """Remove features with variance below *threshold*."""
        self._transformations.append({"transform": "drop_low_variance", "threshold": threshold})
        return self

    def drop_correlated(self, threshold: float = 0.95) -> FilterFeaturesBuilder:
        """Remove highly correlated features (keeps first of each pair)."""
        self._transformations.append({"transform": "drop_correlated", "threshold": threshold})
        return self

    # ------------------------------------------------------------------
    # Feature selection (model-based)
    # ------------------------------------------------------------------

    def select_k_best_mutual_info(self, k: Union[int, float] = 0.8) -> FilterFeaturesBuilder:
        """Select top K features by mutual information with labels."""
        self._transformations.append({"transform": "select_k_best_mutual_info", "k": k})
        return self

    def select_by_rf_importance(
        self,
        threshold: str = "median",
        n_estimators: int = 100,
        random_state: int = 42,
    ) -> FilterFeaturesBuilder:
        """Select features using Random Forest importance scores."""
        self._transformations.append({
            "transform": "select_by_rf_importance",
            "threshold": threshold,
            "n_estimators": n_estimators,
            "random_state": random_state,
        })
        return self

    # ------------------------------------------------------------------
    # Data splitting
    # ------------------------------------------------------------------

    def split(
        self,
        train_ratio: float = 0.7,
        test_ratio: float = 0.2,
        val_ratio: float = 0.1,
        random_state: int = 42,
        shuffle: bool = True,
        stratify: bool = True,
        output_format: str = "parquet",
    ) -> FilterFeaturesBuilder:
        """Split data into train / test / val sets."""
        self._transformations.append({
            "transform": "split",
            "train_ratio": train_ratio,
            "test_ratio": test_ratio,
            "val_ratio": val_ratio,
            "random_state": random_state,
            "shuffle": shuffle,
            "stratify": stratify,
            "output_format": output_format,
        })
        return self


