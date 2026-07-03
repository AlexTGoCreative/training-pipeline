"""Save the trained model, its params, and feature importance."""
import json
import logging
import pickle
from pathlib import Path
from typing import Any, Dict

import pandas as pd

from .models import get_model_config
from .plots import plot_feature_importance
from .serialization import make_json_serializable

logger = logging.getLogger(__name__)


def save_model_outputs(
    model: Any,
    model_type: str,
    params: Dict[str, Any],
    feature_names: pd.Index,
    output_dir: str,
) -> None:
    """Save the trained model, the params it was trained with, and feature importance."""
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

    # ---- Params actually used for this training run (audit copy) ----
    serializable_params = make_json_serializable(params)
    serializable_params['model_type'] = model_type
    with open(metrics_dir / "train_params.json", 'w') as f:
        json.dump(serializable_params, f, indent=2)

    # ---- Feature importance ----
    importance_df = config.feature_importance(model, feature_names)
    importance_df.to_csv(metrics_dir / "feature_importance.csv", index=False)
    logger.info("Metrics saved")

    plot_feature_importance(importance_df, plots_dir)

    logger.info(f"All outputs saved to {root}")
