"""Filter Features Step — tabular data transformations."""
from ..base import Step
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class FilterFeaturesStep(Step, SageMakerStepMixin, LocalStepMixin):
    """Feature filtering step.

    Config produced by :class:`~training_pipeline.builders.FilterFeaturesBuilder`.
    """

    script_name = "filter_features.py"
    default_name = "FilterFeatures"
