"""Generate Statistics Step — computes per-feature statistics grouped by label."""
from ..base import Step
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class GenerateStatisticsStep(Step, SageMakerStepMixin, LocalStepMixin):
    """Statistics generation step.

    Config produced by :class:`~training_pipeline.builders.GenerateStatisticsBuilder`.
    """

    script_name = "generate_statistics.py"
    default_name = "GenerateStatistics"
