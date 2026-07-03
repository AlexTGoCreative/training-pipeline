"""Extract Features Step — configures feature extraction."""
from ..base import Step
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class ExtractFeaturesStep(Step, SageMakerStepMixin, LocalStepMixin):
    """Feature extraction step.

    Config produced by :class:`~training_pipeline.builders.ExtractFeaturesBuilder`.
    """

    script_name = "extract_features.py"
    default_name = "ExtractFeatures"

