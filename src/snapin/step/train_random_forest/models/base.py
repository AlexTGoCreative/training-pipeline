"""Base model configuration interface."""
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import numpy as np
import pandas as pd
import optuna


class ModelConfig(ABC):
    """
    Abstract interface for model-type-specific logic.

    Each model type (XGBoost, Random Forest, etc.) implements this to
    provide its hyperparameter search space, training, prediction,
    feature importance extraction, and serialization.
    """

    @abstractmethod
    def get_params(
        self,
        trial: optuna.Trial,
        random_state: int,
        label_type: str,
    ) -> Dict[str, Any]:
        """Return Optuna-sampled hyperparameters for one trial.

        Args:
            label_type: ``"binary"``, ``"multiclass"``, or ``"soft"``.
        """

    @abstractmethod
    def cv_score(
        self,
        X_train: np.ndarray,
        y_train: np.ndarray,
        params: Dict[str, Any],
        cv_folds: int,
        random_state: int,
        label_type: str,
    ) -> float:
        """Evaluate *params* with cross-validation, return mean score."""

    @abstractmethod
    def train(
        self,
        X_train: np.ndarray,
        y_train: np.ndarray,
        X_val: np.ndarray,
        y_val: np.ndarray,
        params: Dict[str, Any],
    ) -> Any:
        """Train and return the final model."""

    @abstractmethod
    def predict(
        self,
        model: Any,
        X_test: np.ndarray,
        label_type: str,
    ) -> Tuple[np.ndarray, Optional[np.ndarray]]:
        """Return ``(y_pred, y_pred_proba_or_None)``.

        For ``label_type="soft"`` *y_pred* contains continuous
        predictions and the second element is ``None``.
        """

    @abstractmethod
    def feature_importance(
        self,
        model: Any,
        feature_names: pd.Index,
    ) -> pd.DataFrame:
        """Return a DataFrame with columns ['feature', 'importance'], sorted descending."""

    @abstractmethod
    def save(self, model: Any, model_dir: Path) -> None:
        """Persist the model to *model_dir* (pickle is handled by the caller)."""
