"""Local pipeline variant that uploads every step's output to S3."""
from __future__ import annotations

from pathlib import Path
import logging
import shutil

from .local import LocalPipeline
from ..common.s3 import upload_to_s3

logger = logging.getLogger(__name__)


class S3LocalPipeline(LocalPipeline):
    """Run steps locally, then upload artifacts to S3 and clean up.

    Inherits all behaviour from :class:`LocalPipeline` and overrides
    the artifact hooks to persist outputs to the S3 path configured on
    each step (``step.s3_output``).

    Steps that have no ``s3_output`` are left untouched — their local
    output directory is preserved.

    Lifecycle::

        pipeline = S3LocalPipeline("local-s3")
        pipeline.add(step_a).add(step_b)
        pipeline.build()
        pipeline.execute()
    """

    def handle_artifacts(self, step, output_dir: Path) -> None:
        """Upload step outputs to S3.

        Skips the upload when the step has no ``s3_output`` configured.
        """
        if not getattr(step, "s3_output", None):
            logger.info(
                "No s3_output configured for '%s' — skipping upload",
                step.name,
            )
            return

        s3_base = step.get_s3_output_path().rstrip("/")
        uploaded = 0
        for file_path in output_dir.rglob("*"):
            if file_path.is_file():
                relative = file_path.relative_to(output_dir)
                upload_to_s3(str(file_path), f"{s3_base}/{relative}")
                uploaded += 1

        logger.info("Uploaded %d file(s) to %s", uploaded, s3_base)

    def cleanup(self, step, output_dir: Path) -> None:
        """Remove local output after a successful S3 upload.

        Only removes the directory when artifacts were actually uploaded
        (i.e. the step had an ``s3_output``).
        """
        if not getattr(step, "s3_output", None):
            logger.info(
                "Keeping local output for '%s' at %s", step.name, output_dir,
            )
            return

        try:
            if output_dir.exists():
                shutil.rmtree(output_dir)
                logger.info(
                    "Cleaned up local output for '%s': %s",
                    step.name, output_dir,
                )
        except Exception as e:
            logger.warning("Failed to cleanup %s: %s", output_dir, e)
