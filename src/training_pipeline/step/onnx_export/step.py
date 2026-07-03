"""ONNX Export Step — converts a trained model to ONNX format."""
from ..base import Step
from ..sagemaker_mixin import SageMakerStepMixin
from ..local_mixin import LocalStepMixin


class OnnxExportStep(Step, SageMakerStepMixin, LocalStepMixin):
    """ONNX model export step.

    Config produced by :class:`~training_pipeline.builders.OnnxExportBuilder`.
    """

    script_name = "onnx_export.py"
    default_name = "OnnxExport"
