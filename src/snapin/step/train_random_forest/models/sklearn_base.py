"""Shared base for sklearn-based tree ensemble models."""
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedKFold, cross_val_score

from .base import ModelConfig


class SklearnTreeConfig(ModelConfig):
    """
    Base implementation for sklearn ensemble classifiers.

    Subclasses only need to provide ``get_params`` and ``_model_class``.
    """

    @property
    def _model_class(self):
        raise NotImplementedError

    # ------------------------------------------------------------------
    # Shared sklearn logic
    # ------------------------------------------------------------------

    def cv_score(self, X_train, y_train, params, cv_folds, random_state, label_type):
        if label_type == "soft":
            raise NotImplementedError("Soft labels are only supported with XGBoost")
        cv = StratifiedKFold(n_splits=cv_folds, shuffle=True, random_state=random_state)
        model = self._model_class(**params)
        scoring = 'roc_auc' if label_type == "binary" else 'accuracy'
        scores = cross_val_score(model, X_train, y_train, cv=cv, scoring=scoring, n_jobs=-1)
        return float(np.mean(scores))

    def train(self, X_train, y_train, X_val, y_val, params):
        X_combined = np.vstack([X_train, X_val])
        y_combined = np.concatenate([y_train, y_val])
        model = self._model_class(**params)
        model.fit(X_combined, y_combined)
        return model

    def predict(self, model, X_test, label_type):
        if label_type == "soft":
            raise NotImplementedError("Soft labels are only supported with XGBoost")
        y_pred = model.predict(X_test)
        y_proba = None
        if label_type == "binary" and hasattr(model, 'predict_proba'):
            y_proba = model.predict_proba(X_test)[:, 1]
        return y_pred, y_proba

    def feature_importance(self, model, feature_names):
        return (
            pd.DataFrame({'feature': feature_names, 'importance': model.feature_importances_})
            .sort_values('importance', ascending=False)
        )

    def save(self, model, model_dir: Path):
        # pickle is handled by the caller; nothing extra for sklearn
        pass
