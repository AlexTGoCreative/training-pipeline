"""SageMaker remote-execution mixin for :class:`~training_pipeline.step.base.Step`."""
from __future__ import annotations

from typing import List, TYPE_CHECKING
from pathlib import Path
import json
import logging
import tempfile

from .s3_output_mixin import S3OutputMixin

if TYPE_CHECKING:
    from sagemaker.processing import ProcessingInput, ProcessingOutput
    from sagemaker.workflow.steps import ProcessingStep

logger = logging.getLogger(__name__)


class SageMakerStepMixin(S3OutputMixin):
    """Mixin that adds SageMaker Processing-job execution to a Step.

    Inherits S3 output configuration from
    :class:`~training_pipeline.step.s3_output_mixin.S3OutputMixin` and adds
    ``get_inputs``, ``get_outputs``, and ``get_pipeline_step``
    so the step can be compiled into a
    :class:`~training_pipeline.pipeline.sagemaker.SageMakerPipeline`.

    Constructor parameters
    ----------------------
    instance_type : str
        EC2 instance type (default ``"ml.m5.xlarge"``).
    instance_count : int
        Number of instances (default ``1``).
    volume_size : int
        EBS volume size in GB (default ``10``).
    max_runtime : int | None
        Maximum runtime in seconds (default *None* = no limit).
    additional_inputs : list[str] | None
        Extra directories to upload as SageMaker
        :class:`ProcessingInput` objects.  Paths are resolved relative
        to the current working directory when not absolute.
    """

    def __init__(
        self,
        instance_type: str = "ml.m5.xlarge",
        instance_count: int = 1,
        volume_size: int = 10,
        max_runtime: int = None,
        additional_inputs: List[str] = None,
        **kwargs,
    ):
        super().__init__(**kwargs)
        self.instance_type = instance_type
        self.instance_count = instance_count
        self.volume_size = volume_size
        self.max_runtime = max_runtime
        self.additional_inputs = additional_inputs or []

    # -- inputs / outputs ----------------------------------------------

    def get_inputs(self) -> List[ProcessingInput]:
        """Build :class:`ProcessingInput` list for the processing job.

        Default inputs include the package's ``common/`` and ``step/``
        directories.  User-specified ``additional_inputs`` are resolved
        relative to the current working directory.
        """
        from sagemaker.processing import ProcessingInput

        default_dirs = [
            str(self._PACKAGE_DIR / "common"),
            str(self._PACKAGE_DIR / "step"),
        ]
        all_paths = default_dirs + list(self.additional_inputs)

        inputs = []
        for i, input_path in enumerate(all_paths):
            path = Path(input_path)
            if not path.is_absolute():
                path = Path.cwd() / input_path

            inputs.append(
                ProcessingInput(
                    source=str(path),
                    destination=f"/opt/ml/processing/{path.name}",
                    input_name=f"input_{i}",
                )
            )
        return inputs

    def get_outputs(self) -> List[ProcessingOutput]:
        """Build :class:`ProcessingOutput` list for the processing job."""
        from sagemaker.processing import ProcessingOutput

        if not self.s3_output:
            return []

        return [
            ProcessingOutput(
                output_name="output",
                source="/opt/ml/processing/output",
                destination=self.get_s3_output_path(),
            )
        ]

    # -- pipeline step creation ----------------------------------------

    def _upload_config_to_s3(self, sagemaker_session) -> str:
        """Serialise the step's ``config`` to S3 and return the S3 URI.

        The file lands at
        ``<s3_output>/<step_name>/config.json`` when *s3_output* is set,
        otherwise falls back to the session's default bucket.
        """
        import boto3

        config = self.config
        config_json = json.dumps(config)

        session = sagemaker_session.boto_session if hasattr(sagemaker_session, "boto_session") else boto3.Session()
        s3 = session.client("s3")

        if self.s3_output:
            from urllib.parse import urlparse
            parsed = urlparse(self.s3_output)
            bucket = parsed.netloc
            prefix = parsed.path.lstrip("/").rstrip("/")
        else:
            bucket = sagemaker_session.default_bucket()
            prefix = "pipeline-configs"

        step_name_clean = self.name.replace(" ", "_").lower()
        key = f"{prefix}/{step_name_clean}/config.json"
        s3_uri = f"s3://{bucket}/{key}"

        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as tmp:
            tmp.write(config_json)
            tmp_path = tmp.name

        try:
            s3.upload_file(tmp_path, bucket, key)
        finally:
            Path(tmp_path).unlink(missing_ok=True)

        logger.info("Uploaded step config to %s (%d bytes)", s3_uri, len(config_json))
        return s3_uri

    def _upload_runner_to_s3(self, sagemaker_session) -> str:
        """Upload ``runner.py`` to S3 and return its URI.

        ``ScriptProcessor.run(code=...)`` auto-detects local paths vs S3
        URIs via ``urlparse`` on the given string, which misparses a
        Windows absolute path (``C:\\...``) as a URL with scheme ``"c"``.
        Uploading ourselves and passing an ``s3://`` URI sidesteps that
        entirely and works the same on every platform this runs from.
        """
        import boto3

        session = sagemaker_session.boto_session if hasattr(sagemaker_session, "boto_session") else boto3.Session()
        s3 = session.client("s3")

        if self.s3_output:
            from urllib.parse import urlparse
            parsed = urlparse(self.s3_output)
            bucket = parsed.netloc
            prefix = parsed.path.lstrip("/").rstrip("/")
        else:
            bucket = sagemaker_session.default_bucket()
            prefix = "pipeline-configs"

        step_name_clean = self.name.replace(" ", "_").lower()
        key = f"{prefix}/{step_name_clean}/runner.py"
        s3_uri = f"s3://{bucket}/{key}"
        s3.upload_file(self.get_runner_path(), bucket, key)
        logger.info("Uploaded runner script to %s", s3_uri)
        return s3_uri

    def get_pipeline_step(
        self,
        *,
        role: str,
        image_uri: str,
        sagemaker_session,
        depends_on=None,
    ):
        """Create a SageMaker :class:`ProcessingStep` definition.

        Uploads the step's ``config`` to S3 and passes ``--config <s3_uri>``
        as the sole argument to the processing script.

        Args:
            role: IAM role ARN for the processing job.
            image_uri: Docker image URI for the processor.
            sagemaker_session: A :class:`PipelineSession` instance.
            depends_on: Optional list of SageMaker steps to depend on,
                or a single step.
        """
        config_uri = self._upload_config_to_s3(sagemaker_session)
        runner_uri = self._upload_runner_to_s3(sagemaker_session)

        from sagemaker.processing import ScriptProcessor
        from sagemaker.workflow.steps import ProcessingStep

        processor = ScriptProcessor(
            image_uri=image_uri,
            role=role,
            instance_type=self.instance_type,
            instance_count=self.instance_count,
            command=["python3"],
            sagemaker_session=sagemaker_session,
            base_job_name=self.name.lower().replace(" ", "-"),
        )

        inputs = self.get_inputs()
        outputs = self.get_outputs()

        step_args = processor.run(
            code=runner_uri,
            inputs=inputs or None,
            outputs=outputs or None,
            arguments=["--module", self.get_step_module(), "--config", config_uri],
        )

        step_kwargs = {"name": self.name, "step_args": step_args}
        if depends_on:
            # Accept both a single step and a list
            if not isinstance(depends_on, list):
                depends_on = [depends_on]
            step_kwargs["depends_on"] = depends_on

        return ProcessingStep(**step_kwargs)
