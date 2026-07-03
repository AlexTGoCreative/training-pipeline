"""
Feature Extraction Script for SageMaker Pipeline

This script orchestrates feature extraction for one or more labels.
It supports two operating modes controlled by --instance-per-label:

  Parallel mode (--instance-per-label):
    Each EC2 instance processes a single label.  The instance index
    determines which label config to use.

  Sequential mode (default):
    A single instance processes every label one after another.

Each label's sample set can be selected in one of two ways:

  1. Direct S3 prefix listing (``s3_file_lake`` only, no hash-list) —
     every object under the prefix is treated as one sample, e.g. "all
     files in s3://bucket/clean/" and "all files in
     s3://bucket/malicious/". This is the simplest setup: one URI for
     clean samples, one URI for malicious samples.
  2. A JSON hash-list manifest (``s3_hashlist`` + ``json_path``) that
     enumerates which hashes in the file lake belong to this label.

Steps per label:
1. Determine the sample identifiers (list S3 prefix, or load hash-list JSON)
2. Download the corresponding files from S3
3. Run the user-provided feature extractor with label-specific settings
4. Generate an artifact with feature vectors and label for model training
5. Save results to the step's output directory (uploaded to S3 by the pipeline)
"""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import List

from common.s3 import download_from_s3, list_s3_keys, split_s3_path
from step.extract_features.navigate_json import navigate_json
from step.extract_features.sagemaker_utils import get_instance_index
from step.extract_features.process_files import process_files

logger = logging.getLogger(__name__)


def load_hash_list(json_path: str, variable_path: str) -> List[str]:
    """Load hash list from JSON file using dot-notation path."""
    logger.info(f"Loading hash list from path: {variable_path}")

    with open(json_path, 'r') as f:
        data = json.load(f)

    # navigate to the hash list using dot notation
    hash_list = navigate_json(data, variable_path)

    # verify we got a list
    if not isinstance(hash_list, list):
        raise TypeError(f"Expected list at '{variable_path}', got {type(hash_list).__name__}")

    logger.info(f"  Loaded {len(hash_list)} hashes")
    return hash_list


def resolve_sample_ids(label_config: dict, label_output_dir: str) -> List[str]:
    """Determine the list of sample identifiers for a label.

    If ``s3_hashlist`` is set, downloads and parses the JSON manifest.
    Otherwise every object under the label's (or pipeline's) S3 file
    lake prefix is used directly — the recommended path when you just
    have "a bucket of clean files" / "a bucket of malicious files".
    """
    s3_hashlist = label_config.get("s3_hashlist")
    if s3_hashlist:
        json_path = label_config["json_path"]
        local_input_path = os.path.join(label_output_dir, "input.json")
        download_from_s3(s3_hashlist, local_input_path)
        return load_hash_list(local_input_path, json_path)

    s3_file_lake = label_config["s3_file_lake"]
    logger.info(f"  No s3_hashlist configured — listing objects under {s3_file_lake}")
    return list_s3_keys(s3_file_lake)


def process_label(
    label_config: dict,
    instance_index: int,
    extractor,
    extractor_module: str,
    extractor_name: str,
    bucket: str,
    prefix: str,
    batch_size: int,
    output_dir: str,
) -> None:
    """Process a single label: resolve samples, extract features, and export.

    ``bucket``/``prefix`` are the pipeline-level defaults derived from the
    top-level ``s3_file_lake``. A label can override them by setting its
    own ``s3_file_lake`` (see :meth:`ExtractFeaturesBuilder.add_label` and
    :meth:`ExtractFeaturesBuilder.add_label_from_prefix`) -- useful when
    different labels' raw files live in different buckets (e.g. one URI
    for clean samples, another for malicious samples).
    """
    label_name = label_config["name"]
    label_value = label_config["label_value"]

    if label_config.get("s3_file_lake"):
        bucket, prefix = split_s3_path(label_config["s3_file_lake"])

    logger.info(f"\n{'='*80}")
    logger.info(f"PROCESSING LABEL: {label_name.upper()} (index={instance_index})")
    logger.info(f"{'='*80}")
    logger.info(f"  Label name:      {label_name}")
    logger.info(f"  Label value:     {label_value}")
    logger.info(f"  S3 hashlist:     {label_config.get('s3_hashlist') or '(none — listing file lake directly)'}")
    logger.info(f"  S3 file lake:    s3://{bucket}/{prefix}")
    logger.info(f"")

    # create output directory for this label
    label_output_dir = os.path.join(output_dir, label_name)
    Path(label_output_dir).mkdir(parents=True, exist_ok=True)

    logger.info(f"  Extractor:       {extractor_module}.{extractor_name}")
    logger.info(f"  Batch size:      {batch_size}")
    logger.info(f"  Output dir:      {label_output_dir}")
    logger.info(f"")

    # resolve the sample identifiers for this label
    sha_list = resolve_sample_ids(label_config, label_output_dir)

    # process files – safe_mode=True runs each parse in a subprocess to survive segfaults
    feature_builder = process_files(
        sha_list=sha_list,
        bucket=bucket,
        extractor=extractor,
        prefix=prefix,
        batch_size=batch_size,
        label=label_value,
        extractor_module=extractor_module,
        extractor_name=extractor_name,
        safe_mode=True
    )

    # export data
    logger.info(f"\n{'='*80}")
    logger.info(f"SAVING RESULTS FOR '{label_name}'")
    logger.info(f"{'='*80}")

    output_path = os.path.join(label_output_dir, "features")
    feature_builder.export(output_path)

    # save label metadata
    metadata = {
        "instance_index": instance_index,
        "label_name": label_name,
        "label_value": label_value,
        "total_samples": len(feature_builder.features) if hasattr(feature_builder, 'features') else 0,
    }
    metadata_path = os.path.join(label_output_dir, "metadata.json")
    with open(metadata_path, 'w') as f:
        json.dump(metadata, f, indent=2)
    logger.info(f"  Saved metadata to: metadata.json")

    logger.info(f"\n✓ Feature extraction complete for label '{label_name}'!")
    logger.info(f"  Files saved to {label_output_dir}:")
    logger.info(f"    - features.csv")
    logger.info(f"    - features.parquet")
    logger.info(f"    - metadata.json")


def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
    extractor_module = config["extractor_module"]
    extractor_name = config["extractor_name"]
    label_configs = config["label_configs"]
    s3_file_lake = config.get("s3_file_lake", "")
    batch_size = config.get("batch_size", 100)
    instance_per_label = config.get("instance_per_label", False)

    if not isinstance(label_configs, list):
        raise TypeError(f"Expected list for label_configs, got {type(label_configs).__name__}")

    if not label_configs:
        raise ValueError("label_configs cannot be empty")

    logger.info(f"✓ Loaded {len(label_configs)} label configuration(s)")

    # dynamically import the extractor (once for all labels)
    logger.info(f"Loading extractor: {extractor_module}.{extractor_name}")
    try:
        import importlib
        module = importlib.import_module(extractor_module)
        extractor = getattr(module, extractor_name)
        logger.info(f"✓ Loaded extractor: {extractor}")
    except Exception as e:
        logger.error(f"Failed to load extractor {extractor_module}.{extractor_name}: {e}", exc_info=True)
        raise

    # parse the pipeline-level default file lake (labels may override it)
    bucket, prefix = split_s3_path(s3_file_lake) if s3_file_lake else ("", "")

    # determine which labels this instance should process
    instance_index = get_instance_index() if instance_per_label else 0
    labels = [label_configs[instance_index]] if instance_per_label else label_configs

    mode = "instance-per-label" if instance_per_label else "sequential"
    logger.info(f"Mode: {mode} (processing {len(labels)} label(s), instance={instance_index})")

    for i, lc in enumerate(labels):
        process_label(
            label_config=lc,
            instance_index=instance_index if instance_per_label else i,
            extractor=extractor,
            extractor_module=extractor_module,
            extractor_name=extractor_name,
            bucket=bucket,
            prefix=prefix,
            batch_size=batch_size,
            output_dir=output_dir,
        )

    logger.info(f"\n✓ All {len(labels)} label(s) processed successfully!")
