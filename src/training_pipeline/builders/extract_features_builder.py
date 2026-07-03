"""
Extract Features Builder

Fluent builder for the ``extract_features.py`` processing script config.

Usage — samples listed directly from two S3 prefixes (recommended when
you just have "a bucket of clean files" and "a bucket of malicious
files", no separate hash-list manifest)::

    config = (
        ExtractFeaturesBuilder(
            extractor_module="features.pe",
            extractor_name="pe_extractor",
        )
        .add_label_from_prefix(name="clean", s3_uri="s3://my-bucket/clean/", label_value=0)
        .add_label_from_prefix(name="malicious", s3_uri="s3://my-bucket/malicious/", label_value=1)
        .build()
    )

    step = ExtractFeaturesStep(
        name="ExtractFeatures",
        config=config,
        s3_output="s3://bucket/features",
        additional_inputs=["run/features/pe"],
    )

Usage — samples selected via a JSON hash-list manifest::

    config = (
        ExtractFeaturesBuilder(
            extractor_module="features.pe",
            extractor_name="pe_extractor",
            s3_file_lake="s3://bucket/files",
        )
        .add_label(name="clean", s3_hashlist="s3://bucket/clean.json",
                   json_path="_id", label_value=0)
        .add_label(name="malicious", s3_hashlist="s3://bucket/malicious.json",
                   json_path="_id", label_value=1)
        .build()
    )
"""
from __future__ import annotations

from typing import Any, List, Dict

from .base import ConfigBuilder


class ExtractFeaturesBuilder(ConfigBuilder):
    """Builder for ``extract_features.py`` script configuration.

    Accumulates label definitions and extractor settings, then returns
    the complete config dict via :meth:`build`.
    """

    def __init__(
        self,
        extractor_module: str = "",
        extractor_name: str = "",
        s3_file_lake: str = "",
        batch_size: int = 100,
    ) -> None:
        self._extractor_module = extractor_module
        self._extractor_name = extractor_name
        self._s3_file_lake = s3_file_lake
        self._batch_size = batch_size
        self._instance_per_label = False
        self._label_configs: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------

    def extractor_module(self, value: str) -> ExtractFeaturesBuilder:
        """Set the Python module path for the extractor (e.g. ``'features.pe'``)."""
        self._extractor_module = value
        return self

    def extractor_name(self, value: str) -> ExtractFeaturesBuilder:
        """Set the extractor variable name (e.g. ``'pe_extractor'``)."""
        self._extractor_name = value
        return self

    def s3_file_lake(self, value: str) -> ExtractFeaturesBuilder:
        """Set the S3 path to the file lake directory."""
        self._s3_file_lake = value
        return self

    def batch_size(self, value: int) -> ExtractFeaturesBuilder:
        """Number of files to process per batch (default 100)."""
        self._batch_size = value
        return self

    def instance_per_label(self, enabled: bool = True) -> ExtractFeaturesBuilder:
        """When *True* each label gets its own EC2 instance (parallel)."""
        self._instance_per_label = enabled
        return self

    # ------------------------------------------------------------------
    # Labels
    # ------------------------------------------------------------------

    def add_label(
        self,
        name: str,
        s3_hashlist: str,
        json_path: str,
        label_value: int,
        extractor_settings: Dict[str, Any] = None,
        s3_file_lake: str = None,
    ) -> ExtractFeaturesBuilder:
        """Add a label configuration.

        Args:
            name: Label name (e.g. ``"clean"``, ``"malicious"``).
            s3_hashlist: S3 path to JSON hash-list for this label.
            json_path: JSON path to extract hashes (e.g. ``"_id"``).
            label_value: Numeric label (0, 1, 2, …).
            extractor_settings: Optional per-label extractor overrides.
            s3_file_lake: Optional per-label override of the S3 file
                lake — use when different labels' raw files live in
                different buckets/prefixes (e.g. malicious samples
                streamed from a public dataset bucket, clean samples
                from your own bucket). Falls back to the builder-level
                ``s3_file_lake`` when omitted.
        """
        cfg: Dict[str, Any] = {
            "name": name,
            "s3_hashlist": s3_hashlist,
            "json_path": json_path,
            "label_value": label_value,
        }
        if extractor_settings is not None:
            cfg["extractor_settings"] = extractor_settings
        if s3_file_lake is not None:
            cfg["s3_file_lake"] = s3_file_lake
        self._label_configs.append(cfg)
        return self

    def add_label_from_prefix(
        self,
        name: str,
        s3_uri: str,
        label_value: int,
        extractor_settings: Dict[str, Any] = None,
    ) -> ExtractFeaturesBuilder:
        """Add a label whose samples are every object under an S3 prefix.

        Use this when there is no separate hash-list manifest and you
        just want to point at "the bucket of clean files" or "the
        bucket of malicious files" directly — every object key under
        *s3_uri* is treated as one sample (its filename is used as the
        sample identifier, e.g. a SHA-256 hash).

        Args:
            name: Label name (e.g. ``"clean"``, ``"malicious"``).
            s3_uri: ``s3://bucket/prefix`` containing the raw sample
                files for this label.
            label_value: Numeric label (0, 1, 2, …).
            extractor_settings: Optional per-label extractor overrides.
        """
        cfg: Dict[str, Any] = {
            "name": name,
            "s3_file_lake": s3_uri,
            "label_value": label_value,
        }
        if extractor_settings is not None:
            cfg["extractor_settings"] = extractor_settings
        self._label_configs.append(cfg)
        return self

    def add_label_from_merged(
        self,
        name: str,
        s3_merged_file: str,
        label_key: str,
        label_value: int,
        extractor_settings: Dict[str, Any] = None,
    ) -> ExtractFeaturesBuilder:
        """Convenience wrapper for labels from a merged JSON file."""
        return self.add_label(
            name=name,
            s3_hashlist=s3_merged_file,
            json_path=label_key,
            label_value=label_value,
            extractor_settings=extractor_settings,
        )


