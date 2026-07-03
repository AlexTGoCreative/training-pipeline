"""Model Inference Step — batch inference with a trained model."""
from ..step import SnapinStep
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class ModelInferenceStep(SnapinStep, SageMakerStepMixin, LocalStepMixin):
    """Generic model inference step.

    Config produced by :class:`~snapin.builders.ModelInferenceBuilder`.
    """

    script_name = "model_inference.py"
    default_name = "ModelInference"
