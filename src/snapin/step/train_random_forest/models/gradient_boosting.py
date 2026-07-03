"""Gradient Boosting model configuration."""
from sklearn.ensemble import GradientBoostingClassifier

from .sklearn_base import SklearnTreeConfig


class GradientBoostingConfig(SklearnTreeConfig):

    @property
    def _model_class(self):
        return GradientBoostingClassifier

    def get_params(self, trial, random_state, label_type):
        return {
            'n_estimators': trial.suggest_int('n_estimators', 100, 1000),
            'max_depth': trial.suggest_int('max_depth', 3, 10),
            'learning_rate': trial.suggest_float('learning_rate', 0.01, 0.3, log=True),
            'min_samples_split': trial.suggest_int('min_samples_split', 2, 20),
            'min_samples_leaf': trial.suggest_int('min_samples_leaf', 1, 10),
            'max_features': trial.suggest_categorical('max_features', ['sqrt', 'log2', None]),
            'subsample': trial.suggest_float('subsample', 0.6, 1.0),
            'random_state': random_state,
        }
