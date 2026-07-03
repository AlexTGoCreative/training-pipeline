"""Unified configuration loading for training-pipeline processing scripts.

Processing scripts receive a single ``--config <path>`` argument.
The path can be:

- A **local file path** (e.g. ``/tmp/config.json``) — used by
  :class:`~training_pipeline.step.local_mixin.LocalStepMixin`.
- An **S3 URI** (e.g. ``s3://bucket/prefix/config.json``) — used by
  :class:`~training_pipeline.step.sagemaker_mixin.SageMakerStepMixin`.

Usage in a processing script::

    from common.config import load_config

    config = load_config()          # parses --config from sys.argv
    s3_input = config["s3_input_data"]
"""
from __future__ import annotations

import argparse
import json
import logging
import tempfile
from pathlib import Path

logger = logging.getLogger(__name__)


def load_config(argv: list[str] | None = None) -> dict:
    """Parse ``--config <path>`` and return the configuration dict.

    Args:
        argv: Argument list — defaults to ``sys.argv[1:]`` when *None*.

    Returns:
        The parsed JSON configuration as a Python dict.
    """
    parser = argparse.ArgumentParser(
        description="Training pipeline processing step",
    )
    parser.add_argument(
        "--config",
        required=True,
        help="Path to a JSON config file (local path or s3:// URI).",
    )
    args = parser.parse_args(argv)
    return load_config_from_path(args.config)


def load_config_from_path(path: str) -> dict:
    """Load a JSON config from a local path or S3 URI.

    Args:
        path: Local file path or ``s3://bucket/key`` URI.

    Returns:
        Parsed JSON dict.
    """
    if path.startswith("s3://"):
        return _load_from_s3(path)
    return _load_from_local(path)


def _load_from_local(path: str) -> dict:
    """Read JSON from a local file."""
    config_path = Path(path)
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")

    with open(config_path) as f:
        config = json.load(f)

    logger.info("Loaded config from local file: %s", path)
    return config


def _load_from_s3(uri: str) -> dict:
    """Download JSON from S3 and parse it."""
    import boto3

    # Parse s3://bucket/key
    without_scheme = uri[len("s3://"):]
    bucket, _, key = without_scheme.partition("/")

    s3 = boto3.client("s3")
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        tmp_path = tmp.name

    try:
        s3.download_file(bucket, key, tmp_path)
        with open(tmp_path) as f:
            config = json.load(f)
    finally:
        Path(tmp_path).unlink(missing_ok=True)

    logger.info("Loaded config from S3: %s", uri)
    return config
