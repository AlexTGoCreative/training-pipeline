"""Extract Features Step — configures feature extraction."""
from ..step import SnapinStep
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class ExtractFeaturesStep(SnapinStep, SageMakerStepMixin, LocalStepMixin):
    """Feature extraction step.

    Config produced by :class:`~snapin.builders.ExtractFeaturesBuilder`.
    """

    script_name = "extract_features.py"
    default_name = "ExtractFeatures"

