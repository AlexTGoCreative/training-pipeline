"""ONNX Export Step — converts a trained model to ONNX format."""
from ..step import SnapinStep
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class OnnxExportStep(SnapinStep, SageMakerStepMixin, LocalStepMixin):
    """ONNX model export step.

    Config produced by :class:`~snapin.builders.OnnxExportBuilder`.
    """

    script_name = "onnx_export.py"
    default_name = "OnnxExport"
