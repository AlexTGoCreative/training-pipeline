import logging
import boto3
from pathlib import Path
from typing import List, Tuple

logger = logging.getLogger(__name__)


def split_s3_path(s3_path: str) -> Tuple[str, str]:
    """Split S3 path into bucket and prefix/key.
    
    Args:
        s3_path: S3 path in format 's3://bucket/prefix/key'
        
    Returns:
        Tuple of (bucket, prefix) where prefix may be empty string
        
    Raises:
        ValueError: If s3_path doesn't start with 's3://'
    """
    if not s3_path.startswith("s3://"):
        raise ValueError(f"S3 path must start with 's3://', got: {s3_path}")
    
    path_parts = s3_path[5:].split("/", 1)
    bucket = path_parts[0]
    prefix = path_parts[1] if len(path_parts) > 1 else ""
    
    return bucket, prefix


def download_from_s3(s3_path: str, local_path: str) -> None:
    """Download a file from S3 to local path."""
    logger.info(f"Downloading from S3: {s3_path}")
    
    # parse s3 path
    bucket, key = split_s3_path(s3_path)
    
    # create local directory
    Path(local_path).parent.mkdir(parents=True, exist_ok=True)
    
    # download file
    s3_client = boto3.client('s3')
    s3_client.download_file(bucket, key, local_path)
    logger.info(f"  Downloaded to: {local_path}")


def list_s3_keys(s3_uri: str) -> List[str]:
    """List the object key basenames directly under an S3 prefix.

    Used to derive a sample list (e.g. SHA hashes used as filenames)
    straight from a "bucket of files" without a separate hash-list
    manifest — e.g. one URI for clean samples, one for malicious
    samples.

    Args:
        s3_uri: ``s3://bucket/prefix`` — every object under this
            prefix is treated as one sample.

    Returns:
        Basenames (final path segment) of every object found, skipping
        "directory marker" keys that end in ``/``.
    """
    bucket, prefix = split_s3_path(s3_uri)
    if prefix and not prefix.endswith("/"):
        prefix += "/"

    s3_client = boto3.client("s3")
    paginator = s3_client.get_paginator("list_objects_v2")

    keys: List[str] = []
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if key.endswith("/"):
                continue
            keys.append(key.rsplit("/", 1)[-1])

    logger.info(f"Listed {len(keys)} object(s) under s3://{bucket}/{prefix}")
    return keys


def upload_to_s3(local_path: str, s3_path: str) -> None:
    """Upload a file from local path to S3."""
    logger.info(f"Uploading to S3: {s3_path}")
    
    # parse s3 path
    bucket, key = split_s3_path(s3_path)
    
    # upload file
    s3_client = boto3.client('s3')
    s3_client.upload_file(local_path, bucket, key)
    logger.info(f"  Uploaded from: {local_path}")
