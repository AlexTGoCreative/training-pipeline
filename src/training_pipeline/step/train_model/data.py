"""Data loading and preparation for training."""
import logging
from pathlib import Path
from typing import Tuple

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)


def load_data(s3_paths: str) -> pd.DataFrame:
    """
    Download and load parquet data from one or more S3 locations.

    Args:
        s3_paths: Comma-separated S3 paths. Each path can be:
            - A direct .parquet file: s3://bucket/path/features.parquet
            - An S3 prefix (directory): s3://bucket/path/step_output/
              Recursively finds all .parquet files under the prefix.

    All discovered parquet files are loaded and concatenated into a
    single DataFrame.
    """
    import boto3
    from urllib.parse import urlparse
    from common.s3 import download_from_s3

    paths = [p.strip() for p in s3_paths.split(",") if p.strip()]
    logger.info(f"Loading data from {len(paths)} S3 path(s)")

    # Resolve all paths to concrete parquet file keys
    parquet_files: list[str] = []

    for path in paths:
        if path.rstrip('/').endswith('.parquet'):
            parquet_files.append(path)
            logger.info(f"  Direct file: {path}")
        else:
            parsed = urlparse(path)
            bucket = parsed.netloc
            prefix = parsed.path.lstrip('/')
            if not prefix.endswith('/'):
                prefix += '/'

            s3_client = boto3.client('s3')
            paginator = s3_client.get_paginator('list_objects_v2')

            count = 0
            for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
                for obj in page.get('Contents', []):
                    if obj['Key'].endswith('.parquet'):
                        parquet_files.append(f"s3://{bucket}/{obj['Key']}")
                        count += 1
            logger.info(f"  Prefix {path} -> {count} parquet file(s)")

    if not parquet_files:
        raise FileNotFoundError(f"No .parquet files found in: {paths}")

    logger.info(f"Total parquet files to load: {len(parquet_files)}")

    # Download and load
    tmp_dir = Path("/tmp/input_parquet")
    tmp_dir.mkdir(parents=True, exist_ok=True)

    dfs = []
    for i, s3_file in enumerate(parquet_files):
        local_path = tmp_dir / f"part_{i}.parquet"
        download_from_s3(s3_file, str(local_path))
        part_df = pd.read_parquet(local_path)
        logger.info(f"  [{i+1}/{len(parquet_files)}] {s3_file}: {len(part_df):,} rows")
        dfs.append(part_df)

    df = pd.concat(dfs, ignore_index=True)

    logger.info(f"Data loaded: {len(df):,} rows, {len(df.columns)} columns")
    logger.info(f"Columns: {list(df.columns)[:10]}{'...' if len(df.columns) > 10 else ''}")

    if 'label' in df.columns:
        unique = df['label'].nunique()
        if unique <= 20:
            logger.info(f"Label distribution:\n{df['label'].value_counts().to_string()}")
        else:
            logger.info(
                f"Label column: {unique} unique values, "
                f"range [{df['label'].min():.4f}, {df['label'].max():.4f}]"
            )

    return df


def prepare_data(
    df: pd.DataFrame,
    test_size: float,
    val_size: float,
    random_state: int,
    label_type: str = "binary",
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, pd.Index]:
    """
    Split data into train / validation / test sets.

    Args:
        label_type: ``"binary"``, ``"multiclass"``, or ``"soft"``.
            When ``"soft"``, stratified splitting is disabled.

    Returns:
        X_train, X_val, X_test, y_train, y_val, y_test, feature_names
    """
    from sklearn.model_selection import train_test_split

    logger.info("Preparing data for training (label_type=%s)", label_type)

    if 'id' not in df.columns or 'label' not in df.columns:
        raise ValueError("DataFrame must contain 'id' and 'label' columns")

    X = df.drop(columns=['id', 'label'])
    y = df['label']
    feature_names = X.columns

    logger.info(f"Features: {len(feature_names)} columns")

    stratify = None if label_type == "soft" else y

    # First split: separate test set
    X_temp, X_test, y_temp, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=stratify,
    )

    # Second split: separate validation from training
    val_size_adjusted = val_size / (1 - test_size)
    stratify_temp = None if label_type == "soft" else y_temp
    X_train, X_val, y_train, y_val = train_test_split(
        X_temp, y_temp, test_size=val_size_adjusted, random_state=random_state,
        stratify=stratify_temp,
    )

    logger.info(f"Train set: {len(X_train):,} samples")
    logger.info(f"Validation set: {len(X_val):,} samples")
    logger.info(f"Test set: {len(X_test):,} samples")

    return (
        X_train.values, X_val.values, X_test.values,
        y_train.values, y_val.values, y_test.values,
        feature_names,
    )
