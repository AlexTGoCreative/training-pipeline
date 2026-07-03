"""
Transform JSON Builder

Fluent builder for the ``transform_json.py`` processing script config.

Usage::

    config = (
        TransformJsonBuilder()
        .extract_field(
            input_file="s3://bucket/results.json",
            output_file="hashes.json",
            field_path="_id",
        )
        .filter(
            input_file="s3://bucket/data.json",
            output_file="large_files.json",
            field_path="size",
            operator=">",
            value=1000000,
        )
        .build()
    )

    step = TransformJsonStep(name="PrepareData", config=config,
                             s3_output="s3://bucket/output")
"""
from __future__ import annotations

from typing import Any, List, Dict

from .base import SnapinBuilder


class TransformJsonBuilder(SnapinBuilder):
    """Builder for ``transform_json.py`` script configuration."""

    def __init__(self) -> None:
        self._transformations: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Transformation types
    # ------------------------------------------------------------------

    def extract_field(
        self,
        input_file: str,
        output_file: str,
        field_path: str,
    ) -> TransformJsonBuilder:
        """Extract a specific field from each element in a JSON array."""
        self._transformations.append({
            "input_file": input_file,
            "output_file": output_file,
            "transform": "extract_field",
            "field_path": field_path,
        })
        return self

    def filter(
        self,
        input_file: str,
        output_file: str,
        field_path: str,
        operator: str,
        value: Any,
    ) -> TransformJsonBuilder:
        """Filter a JSON array based on a field condition."""
        self._transformations.append({
            "input_file": input_file,
            "output_file": output_file,
            "transform": "filter",
            "field_path": field_path,
            "operator": operator,
            "value": value,
        })
        return self

    def copy(
        self,
        input_file: str,
        output_file: str,
        indent: int = 2,
    ) -> TransformJsonBuilder:
        """Copy a JSON file with optional reformatting."""
        self._transformations.append({
            "input_file": input_file,
            "output_file": output_file,
            "transform": "copy",
            "indent": indent,
        })
        return self

    def merge(
        self,
        input_files: List[str],
        output_file: str,
        labels: List[str] = None,
        merge_mode: str = "labeled_dict",
    ) -> TransformJsonBuilder:
        """Merge multiple JSON files into a single file."""
        cfg: Dict[str, Any] = {
            "output_file": output_file,
            "transform": "merge",
            "input_files": input_files,
            "merge_mode": merge_mode,
        }
        if labels is not None:
            cfg["labels"] = labels
        self._transformations.append(cfg)
        return self

    def sort(
        self,
        input_file: str,
        output_file: str,
        field_path: str = None,
        reverse: bool = False,
    ) -> TransformJsonBuilder:
        """Sort a JSON array by a field or by element value."""
        cfg: Dict[str, Any] = {
            "input_file": input_file,
            "output_file": output_file,
            "transform": "sort",
            "reverse": reverse,
        }
        if field_path is not None:
            cfg["field_path"] = field_path
        self._transformations.append(cfg)
        return self

    def limit(
        self,
        input_file: str,
        output_file: str,
        max_items: int,
    ) -> TransformJsonBuilder:
        """Limit a JSON array to the first *max_items* elements."""
        self._transformations.append({
            "input_file": input_file,
            "output_file": output_file,
            "transform": "limit",
            "max_items": max_items,
        })
        return self

    def delete(self, file: str) -> TransformJsonBuilder:
        """Delete a temporary file (prevents upload to S3)."""
        self._transformations.append({"transform": "delete", "file": file})
        return self

    def custom(
        self,
        input_file: str,
        output_file: str,
        transform_type: str,
        **params: Any,
    ) -> TransformJsonBuilder:
        """Add a custom transformation type."""
        self._transformations.append({
            "input_file": input_file,
            "output_file": output_file,
            "transform": transform_type,
            **params,
        })
        return self


