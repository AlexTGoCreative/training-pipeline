"""Shared plotting helpers for the tuning / training / evaluation steps."""
import logging
from pathlib import Path
from typing import Any, Dict

import numpy as np
import optuna
import pandas as pd

logger = logging.getLogger(__name__)


def plot_optimization_history(study: optuna.Study, plots_dir: Path) -> None:
    """Save the Optuna optimization-history plot for a (possibly warm-started) study."""
    import matplotlib.pyplot as plt

    try:
        fig = optuna.visualization.matplotlib.plot_optimization_history(study)
        fig.figure.savefig(plots_dir / "optimization_history.png", dpi=150, bbox_inches='tight')
        plt.close(fig.figure)
        logger.info("Saved optimization_history.png")
    except Exception as e:
        logger.warning(f"Error generating optimization history plot: {e}")


def plot_feature_importance(importance_df: pd.DataFrame, plots_dir: Path) -> None:
    import matplotlib.pyplot as plt

    if importance_df.empty:
        logger.info("Skipping feature importance plot — no importances to plot")
        return

    try:
        top = importance_df.head(20)
        plt.figure(figsize=(10, 8))
        plt.barh(range(len(top)), top['importance'])
        plt.yticks(range(len(top)), top['feature'])
        plt.xlabel('Importance (Gain)')
        plt.title('Top 20 Feature Importance')
        plt.tight_layout()
        plt.savefig(plots_dir / "feature_importance.png", dpi=150, bbox_inches='tight')
        plt.close()
        logger.info("Saved feature_importance.png")
    except Exception as e:
        logger.warning(f"Error generating feature importance plot: {e}")


def plot_confusion_matrix(test_results: Dict[str, Any], plots_dir: Path) -> None:
    import matplotlib.pyplot as plt
    import seaborn as sns

    try:
        cm = np.array(test_results['confusion_matrix'])
        plt.figure(figsize=(8, 6))
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues')
        plt.ylabel('True Label')
        plt.xlabel('Predicted Label')
        plt.title('Confusion Matrix')
        plt.tight_layout()
        plt.savefig(plots_dir / "confusion_matrix.png", dpi=150, bbox_inches='tight')
        plt.close()
        logger.info("Saved confusion_matrix.png")
    except Exception as e:
        logger.warning(f"Error generating confusion matrix plot: {e}")


def plot_soft_label_diagnostics(test_results: Dict[str, Any], plots_dir: Path) -> None:
    import matplotlib.pyplot as plt

    try:
        preds = test_results.get('predictions', {})
        y_pred = np.array(preds.get('y_pred', []))
        y_test = np.array(preds.get('y_test', []))

        if len(y_pred) == 0:
            return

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
        logger.info("Saved predicted_vs_actual.png and residuals.png")
    except Exception as e:
        logger.warning(f"Error generating soft-label diagnostic plots: {e}")
