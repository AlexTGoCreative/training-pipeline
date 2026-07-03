"""Plot Statistics Step — generates PNG visualisations from statistics."""
from ..step import SnapinStep
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class PlotStatisticsStep(SnapinStep, SageMakerStepMixin, LocalStepMixin):
    """Plot generation step.

    Config produced by :class:`~snapin.builders.PlotStatisticsBuilder`.
    """

    script_name = "plot_statistics.py"
    default_name = "PlotStatistics"
