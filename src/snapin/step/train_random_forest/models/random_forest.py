"""Random Forest model configuration."""
from sklearn.ensemble import RandomForestClassifier

from .sklearn_base import SklearnTreeConfig


class RandomForestConfig(SklearnTreeConfig):

    @property
    def _model_class(self):
        return RandomForestClassifier

    def get_params(self, trial, random_state, label_type):
        return {
            'n_estimators': trial.suggest_int('n_estimators', 100, 1000),
            'max_depth': trial.suggest_int('max_depth', 3, 30),
            'min_samples_split': trial.suggest_int('min_samples_split', 2, 20),
            'min_samples_leaf': trial.suggest_int('min_samples_leaf', 1, 10),
            'max_features': trial.suggest_categorical('max_features', ['sqrt', 'log2', None]),
            'bootstrap': trial.suggest_categorical('bootstrap', [True, False]),
            'criterion': trial.suggest_categorical('criterion', ['gini', 'entropy']),
            'random_state': random_state,
            'n_jobs': -1,
        }
