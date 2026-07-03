import logging
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


class S3HashManager:
    """
    Manage S3 file downloads with hash-based tracking and automatic cleanup.
    
    Features:
    - Download files by hash from S3
    - Track downloads in temporary directory
    - Automatic cleanup by hash
    - Max size limit enforcement
    - Multi-threaded batch downloads
    - Failed download tracking
    
    Usage:
        manager = S3HashManager(bucket='my-bucket', s3_path='files/', max_files=100)
        
        # Download files
        failed = manager.download_batch(['hash1', 'hash2', 'hash3'])
        
        # Get local path
        path = manager.get_path('hash1')
        
        # Cleanup specific files
        manager.delete_batch(['hash1', 'hash2'])
        
        # Cleanup all
        manager.cleanup_all()
    """
    
    def __init__(
        self,
        bucket: str,
        s3_path: str = '',
        max_files: int = 100,
        max_workers: int = 10,
        temp_dir: Optional[str] = None
    ):
        """Initialize the S3 hash manager."""
        self.bucket = bucket
        self.s3_path = s3_path.rstrip('/') + '/' if s3_path else ''
        self.max_files = max_files
        self.max_workers = max_workers
        
        # initialize s3 client with connection pool sized to match thread count
        self.s3_client = boto3.client(
            's3',
            config=Config(max_pool_connections=max(max_workers, 10))
        )
        
        # create temp directory
        if temp_dir:
            self.temp_dir = Path(temp_dir)
            self.temp_dir.mkdir(parents=True, exist_ok=True)
            self._temp_dir_obj = None
        else:
            self._temp_dir_obj = tempfile.TemporaryDirectory()
            self.temp_dir = Path(self._temp_dir_obj.name)
        
        # track downloaded files: hash -> local_path
        self.downloaded_files: Dict[str, Path] = {}
        
        # lock for thread-safe access to downloaded_files
        self._lock = threading.Lock()
        
        logger.info(f"Initialized S3HashManager: bucket={bucket}, path={s3_path}, max_files={max_files}")
    
    def _get_s3_key(self, file_hash: str) -> str:
        """Get the full S3 key for a given hash."""
        return f"{self.s3_path}{file_hash}"
    
    def _get_local_path(self, file_hash: str) -> Path:
        """Get the local path where a hash should be stored."""
        return self.temp_dir / file_hash
    
    def _download_single(self, file_hash: str) -> Optional[str]:
        """Download a single file from S3."""
        try:
            s3_key = self._get_s3_key(file_hash)
            local_path = self._get_local_path(file_hash)
            
            # download from s3
            self.s3_client.download_file(self.bucket, s3_key, str(local_path))
            
            # track the download (thread-safe)
            with self._lock:
                # double-check we haven't exceeded limit while downloading
                if len(self.downloaded_files) >= self.max_files:
                    # cleanup the downloaded file and fail
                    local_path.unlink()
                    return f"Max files limit ({self.max_files}) reached during download"
                
                self.downloaded_files[file_hash] = local_path
            
            logger.debug(f"Downloaded {file_hash} from s3://{self.bucket}/{s3_key}")
            return None
            
        except ClientError as e:
            error_msg = f"Failed to download {file_hash}: {e}"
            logger.warning(error_msg)
            return error_msg
        except Exception as e:
            error_msg = f"Unexpected error downloading {file_hash}: {e}"
            logger.error(error_msg)
            return error_msg
    
    def download_batch(self, hashes: List[str]) -> List[str]:
        """Download multiple files in parallel."""
        # filter out already downloaded files (thread-safe read)
        with self._lock:
            to_download = [h for h in hashes if h not in self.downloaded_files]
            available_slots = self.max_files - len(self.downloaded_files)
        
        if not to_download:
            logger.info("All requested files already downloaded")
            return []
        
        # check size limit and split into downloadable and failed
        if available_slots <= 0:
            logger.warning(f"Max files limit reached ({self.max_files}). Cannot download any more files.")
            return to_download
        
        # only download what fits, mark the rest as failed
        if len(to_download) > available_slots:
            downloadable = to_download[:available_slots]
            pre_rejected = to_download[available_slots:]
            logger.warning(
                f"Max files limit will be reached: "
                f"downloading {len(downloadable)}, "
                f"marking {len(pre_rejected)} as failed"
            )
        else:
            downloadable = to_download
            pre_rejected = []
        
        logger.info(f"Downloading {len(downloadable)} files from S3...")
        
        # download in parallel
        download_failures = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_hash = {
                executor.submit(self._download_single, file_hash): file_hash
                for file_hash in downloadable
            }
            
            for future in as_completed(future_to_hash):
                file_hash = future_to_hash[future]
                error = future.result()
                
                if error:
                    download_failures.append(file_hash)
        
        # combine pre-rejected and download failures
        failed_hashes = pre_rejected + download_failures
        succeeded = len(downloadable) - len(download_failures)
        
        logger.info(
            f"Download complete: {succeeded} succeeded, "
            f"{len(failed_hashes)} failed ({len(pre_rejected)} rejected, {len(download_failures)} failed)"
        )
        
        return failed_hashes
    
    def get_path(self, file_hash: str) -> Optional[Path]:
        """Get the local path for a downloaded file."""
        return self.downloaded_files.get(file_hash)
    
    def is_downloaded(self, file_hash: str) -> bool:
        """Check if a file has been downloaded."""
        return file_hash in self.downloaded_files
    
    def delete_single(self, file_hash: str) -> bool:
        """Delete a single downloaded file."""
        if file_hash not in self.downloaded_files:
            logger.warning(f"Cannot delete {file_hash}: not in downloaded files")
            return False
        
        local_path = self.downloaded_files[file_hash]
        
        try:
            if local_path.exists():
                local_path.unlink()
            del self.downloaded_files[file_hash]
            logger.debug(f"Deleted {file_hash}")
            return True
            
        except Exception as e:
            logger.error(f"Error deleting {file_hash}: {e}")
            return False
    
    def delete_batch(self, hashes: List[str]) -> List[str]:
        """Delete multiple downloaded files."""
        logger.info(f"Deleting {len(hashes)} files...")
        
        failed = []
        for file_hash in hashes:
            if not self.delete_single(file_hash):
                failed.append(file_hash)
        
        logger.info(f"Deleted {len(hashes) - len(failed)} files, {len(failed)} failed")
        return failed
    
    def cleanup_all(self) -> None:
        """Delete all downloaded files and clear tracking."""
        logger.info(f"Cleaning up all {len(self.downloaded_files)} downloaded files")
        
        for file_hash in list(self.downloaded_files.keys()):
            self.delete_single(file_hash)
        
        self.downloaded_files.clear()
    
    def get_downloaded_count(self) -> int:
        """Get the number of currently downloaded files."""
        return len(self.downloaded_files)
    
    def get_downloaded_hashes(self) -> List[str]:
        """Get list of all downloaded file hashes."""
        return list(self.downloaded_files.keys())
    
    def __enter__(self):
        """Context manager entry."""
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit with automatic cleanup."""
        self.cleanup_all()
        if self._temp_dir_obj:
            self._temp_dir_obj.cleanup()
        # close S3 client to free resources
        if hasattr(self, 's3_client'):
            self.s3_client.close()
    
    def __del__(self):
        """Cleanup on deletion."""
        if hasattr(self, '_temp_dir_obj') and self._temp_dir_obj:
            self._temp_dir_obj.cleanup()
        # close S3 client to free resources
        if hasattr(self, 's3_client'):
            self.s3_client.close()
