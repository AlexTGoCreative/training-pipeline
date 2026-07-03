"""SHAP Explainability Step — computes SHAP values for a trained model."""
from ..base import Step
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class ShapExplainabilityStep(Step, SageMakerStepMixin, LocalStepMixin):
    """SHAP explainability step.

    Config produced by :class:`~training_pipeline.builders.ShapExplainabilityBuilder`.
    """

    script_name = "shap_explainability.py"
    default_name = "ShapExplainability"
