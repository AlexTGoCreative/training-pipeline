"""Eval Model Step — evaluates a trained model on the held-out test partition."""
from ..base import Step
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class EvalModelStep(Step, SageMakerStepMixin, LocalStepMixin):
    """Model evaluation step.

    Config produced by :class:`~training_pipeline.builders.EvalModelBuilder`.
    Reproduces the deterministic test split and reports metrics, a
    classification report / confusion matrix (or regression diagnostics
    for ``label_type="soft"``), independent of training and explainability.
    """

    script_name = "eval_model.py"
    default_name = "EvalModel"
