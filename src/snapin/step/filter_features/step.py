"""Filter Features Step — tabular data transformations."""
from ..step import SnapinStep
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class FilterFeaturesStep(SnapinStep, SageMakerStepMixin, LocalStepMixin):
    """Feature filtering step.

    Config produced by :class:`~snapin.builders.FilterFeaturesBuilder`.
    """

    script_name = "filter_features.py"
    default_name = "FilterFeatures"
