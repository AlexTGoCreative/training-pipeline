"""Model evaluation on the held-out test set."""
import json
import logging
from typing import Any, Dict

import numpy as np
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix, classification_report,
    mean_squared_error, mean_absolute_error, r2_score,
)

from .models import get_model_config

logger = logging.getLogger(__name__)


def evaluate_model(
    model: Any,
    X_test: np.ndarray,
    y_test: np.ndarray,
    model_type: str,
    label_type: str = "binary",
) -> Dict[str, Any]:
    """Evaluate *model* on the test set and return metrics.

    For ``label_type="soft"`` returns regression metrics (MSE, RMSE, MAE, R²)
    plus binary accuracy/F1 at a 0.5 threshold.  Otherwise returns the
    standard classification report and confusion matrix.
    """
    logger.info(f"Evaluating {model_type} model on test set (label_type={label_type})")

    config = get_model_config(model_type)

    if label_type == "soft":
        y_pred, _ = config.predict(model, X_test, label_type)

        metrics = {
            'mse': float(mean_squared_error(y_test, y_pred)),
            'rmse': float(np.sqrt(mean_squared_error(y_test, y_pred))),
            'mae': float(mean_absolute_error(y_test, y_pred)),
            'r2': float(r2_score(y_test, y_pred)),
        }

        # Also report classification metrics at the 0.5 threshold
        y_pred_bin = (y_pred > 0.5).astype(int)
        y_test_bin = (y_test > 0.5).astype(int)
        metrics['accuracy_at_0.5'] = float(accuracy_score(y_test_bin, y_pred_bin))
        metrics['f1_at_0.5'] = float(
            f1_score(y_test_bin, y_pred_bin, average='weighted', zero_division=0)
        )

        logger.info(f"Test metrics: {json.dumps(metrics, indent=2)}")

        return {
            'metrics': metrics,
            'predictions': {'y_pred': y_pred.tolist(), 'y_test': y_test.tolist()},
        }

    # -- classification path (binary / multiclass) ---------------------
    y_pred, y_proba = config.predict(model, X_test, label_type)

    metrics = {
        'accuracy': float(accuracy_score(y_test, y_pred)),
        'precision': float(precision_score(y_test, y_pred, average='weighted', zero_division=0)),
        'recall': float(recall_score(y_test, y_pred, average='weighted', zero_division=0)),
        'f1': float(f1_score(y_test, y_pred, average='weighted', zero_division=0)),
    }

    if y_proba is not None:
        metrics['auc'] = float(roc_auc_score(y_test, y_proba))

    logger.info(f"Test metrics: {json.dumps(metrics, indent=2)}")

    report = classification_report(y_test, y_pred, output_dict=True, zero_division=0)
    cm = confusion_matrix(y_test, y_pred)

    return {
        'metrics': metrics,
        'classification_report': report,
        'confusion_matrix': cm.tolist(),
    }
