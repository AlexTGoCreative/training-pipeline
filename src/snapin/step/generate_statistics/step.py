"""Generate Statistics Step — computes per-feature statistics grouped by label."""
from ..step import SnapinStep
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class GenerateStatisticsStep(SnapinStep, SageMakerStepMixin, LocalStepMixin):
    """Statistics generation step.

    Config produced by :class:`~snapin.builders.GenerateStatisticsBuilder`.
    """

    script_name = "generate_statistics.py"
    default_name = "GenerateStatistics"
