"""HP Tuning Step — runs a fresh Optuna hyperparameter search."""
from ..base import Step
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class HPTuningStep(Step, SageMakerStepMixin, LocalStepMixin):
    """Hyperparameter tuning step (Optuna, fresh study).

    Config produced by :class:`~training_pipeline.builders.HPTuningBuilder`.
    Outputs ``best_params.json``, ``tuning_history.json``, and ``study.pkl``
    (consumed by :class:`~training_pipeline.step.hp_tuning_warm_start.step.HPTuningWarmStartStep`).
    """

    script_name = "hp_tuning.py"
    default_name = "HPTuning"
