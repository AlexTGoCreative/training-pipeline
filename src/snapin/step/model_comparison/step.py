"""Model Comparison Step — compares metrics from two inference runs."""
from ..step import SnapinStep
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class ModelComparisonStep(SnapinStep, SageMakerStepMixin, LocalStepMixin):
    """AB model comparison step.

    Config produced by :class:`~snapin.builders.ModelComparisonBuilder`.
    """

    script_name = "model_comparison.py"
    default_name = "ModelComparison"
