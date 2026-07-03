"""Save model, metrics, and plots."""
import json
import logging
import pickle
from pathlib import Path
from typing import Any, Dict

import numpy as np
import pandas as pd
import optuna
import matplotlib.pyplot as plt
import seaborn as sns

from .models import get_model_config

logger = logging.getLogger(__name__)


def save_outputs(
    model: Any,
    model_type: str,
    best_params: Dict[str, Any],
    tuning_history: Dict[str, Any],
    test_results: Dict[str, Any],
    feature_names: pd.Index,
    study: optuna.Study,
    output_dir: str,
    label_type: str = "binary",
) -> None:
    """Save model, metrics, and plots to *output_dir*."""
    config = get_model_config(model_type)

    root = Path(output_dir)
    model_dir = root / "model"
    metrics_dir = root / "metrics"
    plots_dir = root / "plots"

    for d in (model_dir, metrics_dir, plots_dir):
        d.mkdir(parents=True, exist_ok=True)

    logger.info(f"Saving outputs to {root}")

    # ---- Model ----
    config.save(model, model_dir)
    with open(model_dir / "model.pkl", 'wb') as f:
        pickle.dump(model, f)
    logger.info("Model saved")

    # ---- Hyperparameters (JSON-safe) ----
    serializable_params = _make_serializable(best_params)
    serializable_params['model_type'] = model_type

    with open(metrics_dir / "best_params.json", 'w') as f:
        json.dump(serializable_params, f, indent=2)

    with open(metrics_dir / "tuning_history.json", 'w') as f:
        json.dump(tuning_history, f, indent=2)

    with open(metrics_dir / "test_results.json", 'w') as f:
        json.dump(test_results, f, indent=2)

    # ---- Feature importance ----
    importance_df = config.feature_importance(model, feature_names)
    importance_df.to_csv(metrics_dir / "feature_importance.csv", index=False)
    logger.info("Metrics saved")

    # ---- Plots ----
    _save_plots(study, importance_df, test_results, plots_dir, label_type)

    logger.info(f"All outputs saved to {root}")


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

def _make_serializable(params: dict) -> dict:
    out = {}
    for k, v in params.items():
        if isinstance(v, np.integer):
            out[k] = int(v)
        elif isinstance(v, np.floating):
            out[k] = float(v)
        elif isinstance(v, np.bool_):
            out[k] = bool(v)
        else:
            out[k] = v
    return out


def _save_plots(
    study: optuna.Study,
    importance_df: pd.DataFrame,
    test_results: Dict[str, Any],
    plots_dir: Path,
    label_type: str = "binary",
) -> None:
    try:
        fig = optuna.visualization.matplotlib.plot_optimization_history(study)
        fig.savefig(plots_dir / "optimization_history.png", dpi=150, bbox_inches='tight')
        plt.close()

        # Feature importance
        top = importance_df.head(20)
        plt.figure(figsize=(10, 8))
        plt.barh(range(len(top)), top['importance'])
        plt.yticks(range(len(top)), top['feature'])
        plt.xlabel('Importance (Gain)')
        plt.title('Top 20 Feature Importance')
        plt.tight_layout()
        plt.savefig(plots_dir / "feature_importance.png", dpi=150, bbox_inches='tight')
        plt.close()

        if label_type == "soft":
            # Predicted-vs-actual scatter
            preds = test_results.get('predictions', {})
            y_pred = np.array(preds.get('y_pred', []))
            y_test = np.array(preds.get('y_test', []))

            if len(y_pred) > 0:
                plt.figure(figsize=(8, 8))
                plt.scatter(y_test, y_pred, alpha=0.3, s=10)
                lims = [min(y_test.min(), y_pred.min()), max(y_test.max(), y_pred.max())]
                plt.plot(lims, lims, 'r--', linewidth=1, label='ideal')
                plt.xlabel('Actual (soft label)')
                plt.ylabel('Predicted')
                plt.title('Predicted vs Actual')
                plt.legend()
                plt.tight_layout()
                plt.savefig(plots_dir / "predicted_vs_actual.png", dpi=150, bbox_inches='tight')
                plt.close()

                # Residual histogram
                residuals = y_pred - y_test
                plt.figure(figsize=(8, 6))
                plt.hist(residuals, bins=50, edgecolor='black', alpha=0.7)
                plt.axvline(0, color='r', linestyle='--')
                plt.xlabel('Residual (predicted − actual)')
                plt.ylabel('Count')
                plt.title('Residual Distribution')
                plt.tight_layout()
                plt.savefig(plots_dir / "residuals.png", dpi=150, bbox_inches='tight')
                plt.close()
        else:
            # Confusion matrix (classification)
            cm = np.array(test_results['confusion_matrix'])
            plt.figure(figsize=(8, 6))
            sns.heatmap(cm, annot=True, fmt='d', cmap='Blues')
            plt.ylabel('True Label')
            plt.xlabel('Predicted Label')
            plt.title('Confusion Matrix')
            plt.tight_layout()
            plt.savefig(plots_dir / "confusion_matrix.png", dpi=150, bbox_inches='tight')
            plt.close()

        logger.info("Plots saved")
    except Exception as e:
        logger.warning(f"Error generating plots: {e}")
