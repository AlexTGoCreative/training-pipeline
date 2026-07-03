"""HP Tuning Warm Start Step — resumes a prior Optuna study for further refinement."""
from ..base import Step
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class HPTuningWarmStartStep(Step, SageMakerStepMixin, LocalStepMixin):
    """Hyperparameter tuning step that warm-starts from a prior study.

    Config produced by :class:`~training_pipeline.builders.HPTuningWarmStartBuilder`.
    Consumes the ``study.pkl``/``best_params.json`` produced by
    :class:`~training_pipeline.step.hp_tuning.step.HPTuningStep` and produces
    a refined ``best_params.json`` consumed by
    :class:`~training_pipeline.step.train_model.step.TrainModelStep`.
    """

    script_name = "hp_tuning_warm_start.py"
    default_name = "HPTuningWarmStart"
