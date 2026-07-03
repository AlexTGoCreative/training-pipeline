"""Query DocumentDB Step — queries a DocumentDB collection."""
from ..step import SnapinStep
from ..s3_output_mixin import S3OutputMixin
from ..local_mixin import LocalStepMixin


class QueryDocumentDbStep(SnapinStep, S3OutputMixin, LocalStepMixin):
    """DocumentDB query step (local execution with optional S3 output).

    Includes :class:`~snapin.step.s3_output_mixin.S3OutputMixin` so it
    can participate in an :class:`~snapin.pipeline.s3_local.S3LocalPipeline`
    that auto-uploads results to S3 after local execution.

    Config produced by :class:`~snapin.builders.QueryDocumentDbBuilder`.
    """

    script_name = "query_documentdb.py"
    default_name = "QueryDocumentDb"
