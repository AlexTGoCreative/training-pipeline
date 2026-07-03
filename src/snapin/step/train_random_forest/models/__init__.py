"""Model registry — maps model-type strings to ModelConfig instances."""
from .base import ModelConfig
from .xgboost_model import XGBoostConfig
from .random_forest import RandomForestConfig
from .extra_trees import ExtraTreesConfig
from .gradient_boosting import GradientBoostingConfig

MODEL_REGISTRY: dict[str, ModelConfig] = {
    'xgboost': XGBoostConfig(),
    'random_forest': RandomForestConfig(),
    'extra_trees': ExtraTreesConfig(),
    'gradient_boosting': GradientBoostingConfig(),
}

SUPPORTED_MODELS = list(MODEL_REGISTRY.keys())


def register_model(name: str, config: ModelConfig) -> None:
    """Register a custom model type so it can be used with TrainRandomForestStep.

    Args:
        name: Short identifier for the model (e.g., ``'my_custom_model'``).
        config: A :class:`ModelConfig` instance that implements the model logic.

    Raises:
        TypeError: If *config* is not a :class:`ModelConfig` instance.

    Example::

        from snapin.step.train_random_forest.models import register_model, ModelConfig

        class MyModelConfig(ModelConfig):
            ...  # implement abstract methods

        register_model('my_model', MyModelConfig())
    """
    if not isinstance(config, ModelConfig):
        raise TypeError(
            f"config must be a ModelConfig instance, got {type(config).__name__}"
        )
    MODEL_REGISTRY[name] = config
    # keep SUPPORTED_MODELS in sync
    if name not in SUPPORTED_MODELS:
        SUPPORTED_MODELS.append(name)


def get_model_config(model_type: str) -> ModelConfig:
    """Look up the config for *model_type*, raising on unknown types."""
    if model_type not in MODEL_REGISTRY:
        raise ValueError(
            f"Unknown model type '{model_type}'. "
            f"Supported: {SUPPORTED_MODELS}"
        )
    return MODEL_REGISTRY[model_type]


__all__ = [
    'ModelConfig',
    'MODEL_REGISTRY',
    'SUPPORTED_MODELS',
    'get_model_config',
    'register_model',
]
