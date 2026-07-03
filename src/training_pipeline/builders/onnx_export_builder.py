"""
ONNX Export Builder

Fluent builder for the ``onnx_export.py`` processing script config.

Usage::

    config = (
        OnnxExportBuilder()
        .s3_model_dir("s3://bucket/train_output/")
        .opset_version(15)
        .build()
    )

    step = OnnxExportStep(name="OnnxExport", config=config,
                          s3_output="s3://bucket/output")
"""
from __future__ import annotations

from .base import ConfigBuilder


class OnnxExportBuilder(ConfigBuilder):
    """Builder for ``onnx_export.py`` script configuration."""

    def __init__(self) -> None:
        self._s3_model_dir: str = ""
        self._opset_version: int = 15

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------

    def s3_model_dir(self, path: str) -> OnnxExportBuilder:
        """S3 path to the training step output directory."""
        self._s3_model_dir = path
        return self

    def opset_version(self, version: int) -> OnnxExportBuilder:
        """ONNX opset version (default 15)."""
        self._opset_version = version
        return self
