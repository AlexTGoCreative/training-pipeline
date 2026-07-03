import os
import json
import signal
import logging
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed

from step.extract_features.s3_hash import S3HashManager
from step.extract_features.feature_builder import FeatureBuilder
from step.extract_features import Extractor


PARSE_TIMEOUT = 60  # seconds per file


logger = logging.getLogger(__name__)


def _extract_in_subprocess(
    file_path: str,
    extractor_module: str,
    extractor_name: str,
    output_path: str,
    timeout: int = PARSE_TIMEOUT,
) -> Optional[Dict[str, float]]:
    """Run extraction in a child process so a segfault only kills the child."""
    script = f'''
import sys, json, os
if os.path.exists("/opt/ml/processing"):
    sys.path.insert(0, "/opt/ml/processing")
try:
    import importlib
    mod = importlib.import_module("{extractor_module}")
    extractor = getattr(mod, "{extractor_name}")
    extractor.init()
    features = extractor.extract("{file_path}")
    if features:
        with open("{output_path}", "w") as f:
            json.dump(features, f)
        sys.exit(0)
    else:
        sys.exit(1)
except Exception as e:
    print(f"Extraction error: {{e}}", file=sys.stderr)
    sys.exit(1)
'''
    try:
        result = subprocess.run(
            [sys.executable, "-c", script],
            timeout=timeout,
            capture_output=True,
            text=True,
        )

        if result.returncode == 0 and os.path.exists(output_path):
            with open(output_path, "r") as f:
                return json.load(f)

        if result.returncode < 0:
            sig = -result.returncode
            sig_name = signal.Signals(sig).name if sig in signal.Signals._value2member_map_ else str(sig)
            logger.warning(f"  ✗ Parser crashed ({sig_name}): {Path(file_path).name}")
        elif result.returncode != 0:
            stderr = (result.stderr or "").strip()[:200]
            logger.warning(f"  ✗ Extraction failed (exit {result.returncode}): {Path(file_path).name}: {stderr}")

        return None
    except subprocess.TimeoutExpired:
        logger.warning(f"  ✗ Timed out after {timeout}s: {Path(file_path).name}")
        return None
    except Exception as e:
        logger.error(f"  ✗ Subprocess error for {Path(file_path).name}: {e}")
        return None
    finally:
        try:
            os.unlink(output_path)
        except OSError:
            pass


def _run_parallel(
    hashes: List[str],
    extract_fn: Callable[[str], Tuple[str, Optional[dict]]],
    feature_builder: FeatureBuilder,
    label: int,
    batch_idx: int,
    num_workers: int,
) -> Tuple[int, int]:
    """Execute *extract_fn* over *hashes* in a thread pool and collect results."""
    success = fail = 0
    with ThreadPoolExecutor(max_workers=num_workers) as pool:
        futures = {pool.submit(extract_fn, sha): sha for sha in hashes}
        for i, future in enumerate(as_completed(futures), 1):
            sha, features = future.result()
            logger.info(f"[Batch {batch_idx}, {i}/{len(hashes)}] {sha}")
            if features:
                feature_builder.add(id=sha, label=label, features=features)
                success += 1
            else:
                fail += 1
    return success, fail


def process_files(
    sha_list: List[str],
    bucket: str,
    extractor: Extractor,
    prefix: str = "",
    batch_size: int = 100,
    label: int = 0,
    extractor_module: str = "",
    extractor_name: str = "",
    safe_mode: bool = True,
) -> FeatureBuilder:
    """Download files in batches and extract features.

    Args:
        sha_list: SHA hashes to process.
        bucket: S3 bucket containing the files.
        extractor: Extractor instance (used only when *safe_mode* is False).
        prefix: S3 key prefix.
        batch_size: Files to download per batch.
        label: Numeric label applied to every sample.
        extractor_module: Module path for subprocess isolation (e.g. ``features.pe``).
        extractor_name: Extractor variable name (e.g. ``pe_extractor``).
        safe_mode: When True each file is parsed in its own subprocess so a
            parser segfault does not kill the job.

    Returns:
        :class:`FeatureBuilder` populated with the extracted features.
    """
    if safe_mode and (not extractor_module or not extractor_name):
        logger.warning("safe_mode requires extractor_module/extractor_name – falling back to in-process mode.")
        safe_mode = False

    if not safe_mode and hasattr(extractor, "init"):
        extractor.init()

    s3_manager = S3HashManager(bucket=bucket, s3_path=prefix, max_files=batch_size)
    feature_builder = FeatureBuilder()
    num_workers = os.cpu_count() or 1
    tmp_dir = tempfile.mkdtemp(prefix="extract_")

    mode_str = "subprocess (crash-safe)" if safe_mode else "threaded (in-process)"
    logger.info(f"Using {num_workers} workers in {mode_str} mode")

    # ---- build the per-file extraction function once ----
    def _make_safe_fn():
        def fn(sha: str) -> Tuple[str, Optional[dict]]:
            path = s3_manager.get_path(sha)
            if not path or not path.exists():
                logger.error(f"  ✗ File not found: {path}")
                return sha, None
            out = os.path.join(tmp_dir, f"{sha}.json")
            return sha, _extract_in_subprocess(str(path), extractor_module, extractor_name, out)
        return fn

    def _make_inprocess_fn():
        def fn(sha: str) -> Tuple[str, Optional[dict]]:
            try:
                path = s3_manager.get_path(sha)
                if not path or not path.exists():
                    logger.error(f"  ✗ File not found: {path}")
                    return sha, None
                features = extractor.extract(str(path))
                if not features:
                    logger.warning(f"  ✗ Extraction returned None: {sha}")
                return sha, features or None
            except Exception as e:
                logger.error(f"  ✗ Error processing {sha}: {e}", exc_info=True)
                return sha, None
        return fn

    extract_fn = _make_safe_fn() if safe_mode else _make_inprocess_fn()

    # ---- batch loop ----
    success_count = fail_count = 0
    total_batches = -(-len(sha_list) // batch_size)  # ceil division

    for batch_idx in range(total_batches):
        batch = sha_list[batch_idx * batch_size : (batch_idx + 1) * batch_size]

        logger.info(f"\n{'='*80}")
        logger.info(f"BATCH {batch_idx + 1}/{total_batches}: {len(batch)} files")
        logger.info(f"{'='*80}")

        failed_downloads = s3_manager.download_batch(batch)
        if failed_downloads:
            logger.warning(f"  {len(failed_downloads)} downloads failed")
            fail_count += len(failed_downloads)

        downloaded = s3_manager.get_downloaded_hashes()
        logger.info(f"Processing {len(downloaded)} files with {num_workers} workers…\n")

        s, f = _run_parallel(downloaded, extract_fn, feature_builder, label, batch_idx + 1, num_workers)
        success_count += s
        fail_count += f

        s3_manager.cleanup_all()

    # cleanup
    try:
        os.rmdir(tmp_dir)
    except OSError:
        pass

    logger.info(f"\n{'='*80}")
    logger.info(f"SUMMARY  total={len(sha_list)}  ok={success_count}  fail={fail_count}  "
                f"rate={success_count / max(len(sha_list), 1) * 100:.1f}%")
    logger.info(f"{'='*80}")

    return feature_builder
