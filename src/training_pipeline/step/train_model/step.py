"""Train Model Step — trains a tree-ensemble model with Optuna-driven hyperparameter tuning."""
from ..base import Step
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class TrainModelStep(Step, SageMakerStepMixin, LocalStepMixin):
    """Model training step with automated hyperparameter tuning (Optuna).

    Supports ``xgboost``, ``random_forest``, ``extra_trees``, and
    ``gradient_boosting`` (see
    :mod:`training_pipeline.step.train_model.models`).

    Config produced by :class:`~training_pipeline.builders.TrainModelBuilder`.
    """

    script_name = "train_model.py"
    default_name = "TrainModel"
