"""XGBoost model configuration with soft-label support."""
import logging
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import numpy as np
import pandas as pd
import xgboost as xgb
import optuna
from sklearn.model_selection import KFold, StratifiedKFold
from sklearn.metrics import roc_auc_score, accuracy_score, mean_squared_error

from .base import ModelConfig

logger = logging.getLogger(__name__)


class XGBoostConfig(ModelConfig):

    def get_params(self, trial, random_state, label_type):
        params = {
            'tree_method': 'hist',
            'random_state': random_state,
            'max_depth': trial.suggest_int('max_depth', 3, 10),
            'learning_rate': trial.suggest_float('learning_rate', 0.01, 0.3, log=True),
            'n_estimators': trial.suggest_int('n_estimators', 100, 1000),
            'min_child_weight': trial.suggest_int('min_child_weight', 1, 10),
            'subsample': trial.suggest_float('subsample', 0.6, 1.0),
            'colsample_bytree': trial.suggest_float('colsample_bytree', 0.6, 1.0),
            'gamma': trial.suggest_float('gamma', 0.0, 5.0),
            'reg_alpha': trial.suggest_float('reg_alpha', 0.0, 5.0),
            'reg_lambda': trial.suggest_float('reg_lambda', 0.0, 5.0),
        }

        if label_type == "soft":
            params['objective'] = 'reg:squarederror'
            params['eval_metric'] = 'rmse'
        elif label_type == "binary":
            params['objective'] = 'binary:logistic'
            params['eval_metric'] = 'logloss'
        else:
            params['objective'] = 'multi:softmax'
            params['eval_metric'] = 'mlogloss'

        return params

    def cv_score(self, X_train, y_train, params, cv_folds, random_state, label_type):
        if label_type == "soft":
            cv = KFold(n_splits=cv_folds, shuffle=True, random_state=random_state)
            splits = cv.split(X_train)
        else:
            cv = StratifiedKFold(n_splits=cv_folds, shuffle=True, random_state=random_state)
            splits = cv.split(X_train, y_train)

        cv_scores = []
        for train_idx, val_idx in splits:
            X_tr, X_val = X_train[train_idx], X_train[val_idx]
            y_tr, y_val = y_train[train_idx], y_train[val_idx]

            dtrain = xgb.DMatrix(X_tr, label=y_tr)
            dval = xgb.DMatrix(X_val, label=y_val)

            model = xgb.train(
                params,
                dtrain,
                num_boost_round=params['n_estimators'],
                evals=[(dval, 'validation')],
                early_stopping_rounds=50,
                verbose_eval=False,
            )

            preds = model.predict(dval)

            if label_type == "soft":
                # Negative MSE so higher = better (Optuna maximises)
                score = -float(mean_squared_error(y_val, preds))
            elif label_type == "binary":
                score = roc_auc_score(y_val, preds)
            else:
                score = accuracy_score(y_val, preds.argmax(axis=1))

            cv_scores.append(score)

        return float(np.mean(cv_scores))

    def train(self, X_train, y_train, X_val, y_val, params):
        dtrain = xgb.DMatrix(X_train, label=y_train)
        dval = xgb.DMatrix(X_val, label=y_val)

        n_estimators = params.pop('n_estimators')

        model = xgb.train(
            params,
            dtrain,
            num_boost_round=n_estimators,
            evals=[(dtrain, 'train'), (dval, 'validation')],
            early_stopping_rounds=50,
            verbose_eval=100,
        )

        logger.info(f"XGBoost training complete. Best iteration: {model.best_iteration}")
        return model

    def predict(self, model, X_test, label_type):
        dtest = xgb.DMatrix(X_test)
        raw = model.predict(dtest)

        if label_type == "soft":
            # Continuous predictions — no thresholding
            return raw, None
        elif label_type == "binary":
            return (raw > 0.5).astype(int), raw
        else:
            return raw.argmax(axis=1), None

    def feature_importance(self, model, feature_names):
        importance = model.get_score(importance_type='gain')
        if not importance:
            logger.warning("Model produced no split-based feature importances (degenerate/constant model)")
            return pd.DataFrame(columns=['feature', 'importance'])
        return (
            pd.DataFrame([
                {'feature': feature_names[int(k.replace('f', ''))], 'importance': v}
                for k, v in importance.items()
            ])
            .sort_values('importance', ascending=False)
        )

    def save(self, model, model_dir: Path):
        model.save_model(str(model_dir / "model.json"))
