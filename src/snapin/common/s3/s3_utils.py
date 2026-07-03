import logging
import boto3
from pathlib import Path
from typing import Tuple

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


def upload_to_s3(local_path: str, s3_path: str) -> None:
    """Upload a file from local path to S3."""
    logger.info(f"Uploading to S3: {s3_path}")
    
    # parse s3 path
    bucket, key = split_s3_path(s3_path)
    
    # upload file
    s3_client = boto3.client('s3')
    s3_client.upload_file(local_path, bucket, key)
    logger.info(f"  Uploaded from: {local_path}")
