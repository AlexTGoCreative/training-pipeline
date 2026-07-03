"""Transform JSON Step — applies JSON transformation operations."""
from ..step import SnapinStep
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class TransformJsonStep(SnapinStep, SageMakerStepMixin, LocalStepMixin):
    """JSON transformation step.

    Config produced by :class:`~snapin.builders.TransformJsonBuilder`.
    """

    script_name = "transform_json.py"
    default_name = "TransformJson"
