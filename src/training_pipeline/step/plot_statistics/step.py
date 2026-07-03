"""Plot Statistics Step — generates PNG visualisations from statistics."""
from ..base import Step
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class PlotStatisticsStep(Step, SageMakerStepMixin, LocalStepMixin):
    """Plot generation step.

    Config produced by :class:`~training_pipeline.builders.PlotStatisticsBuilder`.
    """

    script_name = "plot_statistics.py"
    default_name = "PlotStatistics"
