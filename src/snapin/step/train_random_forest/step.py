"""Train Random Forest Step — model training with hyperparameter tuning."""
from ..step import SnapinStep
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class TrainRandomForestStep(SnapinStep, SageMakerStepMixin, LocalStepMixin):
    """Random forest model training step.

    Config produced by :class:`~snapin.builders.TrainRandomForestBuilder`.
    """

    script_name = "train_random_forest.py"
    default_name = "TrainRandomForest"

