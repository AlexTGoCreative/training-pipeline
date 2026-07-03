"""S3 output configuration mixin for :class:`~snapin.step.step.SnapinStep`."""
from __future__ import annotations


class S3OutputMixin:
    """Mixin that adds S3 output path configuration to a SnapinStep.

    Any step that needs to declare an S3 output destination should
    include this mixin (or one that inherits it, such as
    :class:`~snapin.step.sagemaker_mixin.SageMakerStepMixin` or
    :class:`~snapin.step.s3_local_mixin.S3LocalStepMixin`).

    Constructor parameters
    ----------------------
    s3_output : str
        Base S3 URI (e.g. ``s3://bucket/prefix``).  When empty, all
        path helpers return ``""``.
    """

    def __init__(self, s3_output: str = "", **kwargs):
        super().__init__(**kwargs)
        self.s3_output = s3_output

    # -- path helpers --------------------------------------------------

    def get_s3_output_path(self) -> str:
        """Build the S3 output prefix for this step.

        Format: ``<s3_output>/<script_basename>/<step_name>/``
        """
        if not self.s3_output:
            return ""

        script_basename = (
            self.script_name.replace(".py", "") if self.script_name else "output"
        )
        step_name_clean = self.name.replace(" ", "_").lower()
        return f"{self.s3_output.rstrip('/')}/{script_basename}/{step_name_clean}/"

    def get_s3_output_file(self, filename: str) -> str:
        """Return the full S3 path for a specific output file."""
        output_path = self.get_s3_output_path()
        if not output_path:
            return ""
        return f"{output_path.rstrip('/')}/{filename}"
