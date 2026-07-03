"""SHAP Explainability Step — computes SHAP values for a trained model."""
from ..step import SnapinStep
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class ShapExplainabilityStep(SnapinStep, SageMakerStepMixin, LocalStepMixin):
    """SHAP explainability step.

    Config produced by :class:`~snapin.builders.ShapExplainabilityBuilder`.
    """

    script_name = "shap_explainability.py"
    default_name = "ShapExplainability"
