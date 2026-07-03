"""
Builders for pipeline step configurations.

Each builder corresponds 1-to-1 with a processing script.  Use the
builder's fluent API to accumulate settings, then call ``.build()`` to
obtain the config dict that is forwarded to the step.
"""

from .base import SnapinBuilder
from .extract_features_builder import ExtractFeaturesBuilder
from .filter_features_builder import FilterFeaturesBuilder
from .generate_statistics_builder import GenerateStatisticsBuilder
from .model_comparison_builder import ModelComparisonBuilder
from .model_inference_builder import ModelInferenceBuilder
from .onnx_export_builder import OnnxExportBuilder
from .plot_statistics_builder import PlotStatisticsBuilder
from .query_documentdb_builder import QueryDocumentDbBuilder, FilterOperation, ExportField
from .shap_explainability_builder import ShapExplainabilityBuilder
from .train_random_forest_builder import TrainRandomForestBuilder
from .transform_json_builder import TransformJsonBuilder

__all__ = [
    'SnapinBuilder',
    'ExtractFeaturesBuilder',
    'FilterFeaturesBuilder',
    'GenerateStatisticsBuilder',
    'ModelComparisonBuilder',
    'ModelInferenceBuilder',
    'OnnxExportBuilder',
    'PlotStatisticsBuilder',
    'QueryDocumentDbBuilder',
    'FilterOperation',
    'ExportField',
    'ShapExplainabilityBuilder',
    'TrainRandomForestBuilder',
    'TransformJsonBuilder',
]
