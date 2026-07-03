"""
ONNX Export Script for XGBoost and sklearn Models

This script converts a trained model (from the TrainRandomForest step) into
ONNX format for portable, high-performance inference.

Supported input formats:
- model.json: XGBoost native format (preferred for XGBoost models)
- model.pkl: Python pickle (any model type)

The script auto-detects the model type from the available files and converts
using the appropriate library (onnxmltools for XGBoost, skl2onnx for sklearn).

Input:
    S3 path to the training step output directory, which should contain:
    - model/model.json (XGBoost) and/or model/model.pkl (any)
    - metrics/best_params.json (to determine model type and feature count)

Output:
    - model.onnx: The converted ONNX model
    - export_metadata.json: Conversion metadata (model type, opset, feature count, etc.)
"""
from __future__ import annotations

import json
import logging
import pickle
from pathlib import Path
from typing import Tuple, Any, Optional

import numpy as np
import onnx

from common.s3 import download_from_s3, split_s3_path

logger = logging.getLogger(__name__)


def download_model_artifacts(s3_model_dir: str) -> Tuple[Optional[Path], Optional[Path], Optional[dict]]:
    """
    Download model artifacts from the training step's S3 output.

    Looks for:
    - model/model.json (XGBoost native)
    - model/model.pkl (pickle, any model type)
    - metrics/best_params.json (metadata)

    Returns:
        (model_json_path, model_pkl_path, best_params)
    """
    tmp_dir = Path("/tmp/onnx_export_input")
    tmp_dir.mkdir(parents=True, exist_ok=True)

    s3_base = s3_model_dir.rstrip('/')

    model_json_path = None
    model_pkl_path = None
    best_params = None

    # Try downloading model.json (XGBoost native)
    try:
        local_json = tmp_dir / "model.json"
        download_from_s3(f"{s3_base}/model/model.json", str(local_json))
        model_json_path = local_json
        logger.info("✓ Downloaded model.json (XGBoost native format)")
    except Exception as e:
        logger.info(f"No model.json found (expected for non-XGBoost models): {e}")

    # Try downloading model.pkl (pickle, all model types)
    try:
        local_pkl = tmp_dir / "model.pkl"
        download_from_s3(f"{s3_base}/model/model.pkl", str(local_pkl))
        model_pkl_path = local_pkl
        logger.info("✓ Downloaded model.pkl (pickle format)")
    except Exception as e:
        logger.info(f"No model.pkl found: {e}")

    # Try downloading best_params.json for metadata
    try:
        local_params = tmp_dir / "best_params.json"
        download_from_s3(f"{s3_base}/metrics/best_params.json", str(local_params))
        with open(local_params) as f:
            best_params = json.load(f)
        logger.info(f"✓ Downloaded best_params.json (model_type: {best_params.get('model_type', 'unknown')})")
    except Exception as e:
        logger.info(f"No best_params.json found: {e}")

    if not model_json_path and not model_pkl_path:
        raise FileNotFoundError(
            f"No model files found at {s3_base}/model/. "
            "Expected model.json (XGBoost) or model.pkl (any model type)."
        )

    return model_json_path, model_pkl_path, best_params


def load_model(
    model_json_path: Optional[Path],
    model_pkl_path: Optional[Path],
    best_params: Optional[dict]
) -> Tuple[Any, str, Optional[int]]:
    """
    Load the trained model from disk.

    Determines model type from best_params or by inspecting the loaded object.

    Returns:
        (model, model_type, n_features)
    """
    import xgboost as xgb

    model_type = best_params.get('model_type', 'unknown') if best_params else 'unknown'

    # For XGBoost: prefer loading from model.json (native format)
    if model_type == 'xgboost' and model_json_path and model_json_path.exists():
        logger.info("Loading XGBoost model from model.json (native format)")
        booster = xgb.Booster()
        booster.load_model(str(model_json_path))

        # Get feature count from booster config
        n_features = _get_xgboost_feature_count(booster)
        logger.info(f"  Loaded XGBoost Booster with {n_features} features")
        return booster, 'xgboost', n_features

    # Fallback: load from pickle
    if model_pkl_path and model_pkl_path.exists():
        logger.info("Loading model from model.pkl (pickle format)")
        with open(model_pkl_path, 'rb') as f:
            model = pickle.load(f)

        # Detect model type if unknown
        if model_type == 'unknown':
            model_type = _detect_model_type(model)
            logger.info(f"  Auto-detected model type: {model_type}")

        # Get feature count
        n_features = _get_feature_count(model, model_type)
        logger.info(f"  Loaded {model_type} model with {n_features} features")
        return model, model_type, n_features

    raise FileNotFoundError("No usable model file found")


def _get_xgboost_feature_count(booster) -> int:
    """Extract feature count from an XGBoost Booster."""
    try:
        config = json.loads(booster.save_config())
        n_features = int(config['learner']['learner_model_param']['num_feature'])
        return n_features
    except Exception:
        # Fallback: count from feature names
        try:
            return len(booster.feature_names) if booster.feature_names else 0
        except Exception:
            return 0


def _detect_model_type(model) -> str:
    """Detect model type from the loaded object."""
    import xgboost as xgb
    from sklearn.ensemble import (
        RandomForestClassifier,
        ExtraTreesClassifier,
        GradientBoostingClassifier
    )

    if isinstance(model, (xgb.Booster, xgb.XGBClassifier)):
        return 'xgboost'
    elif isinstance(model, RandomForestClassifier):
        return 'random_forest'
    elif isinstance(model, ExtraTreesClassifier):
        return 'extra_trees'
    elif isinstance(model, GradientBoostingClassifier):
        return 'gradient_boosting'
    else:
        return 'unknown'


def _get_feature_count(model, model_type: str) -> int:
    """Get the number of input features from a model."""
    import xgboost as xgb

    if model_type == 'xgboost':
        if isinstance(model, xgb.Booster):
            return _get_xgboost_feature_count(model)
        elif hasattr(model, 'n_features_in_'):
            return model.n_features_in_
    elif hasattr(model, 'n_features_in_'):
        return model.n_features_in_

    return 0


def convert_to_onnx(
    model,
    model_type: str,
    n_features: int,
    opset_version: int
) -> onnx.ModelProto:
    """
    Convert a trained model to ONNX format.

    Uses onnxmltools for XGBoost and skl2onnx for sklearn models.

    Returns:
        ONNX model proto
    """
    from onnxmltools.convert.common.data_types import FloatTensorType

    initial_type = [("float_input", FloatTensorType([None, n_features]))]

    logger.info(f"Converting {model_type} model to ONNX (opset={opset_version}, features={n_features})")

    if model_type == 'xgboost':
        import onnxmltools
        onnx_model = onnxmltools.convert_xgboost(
            model,
            initial_types=initial_type,
            target_opset=opset_version
        )
    else:
        # sklearn models (random_forest, extra_trees, gradient_boosting)
        from skl2onnx import convert_sklearn
        onnx_model = convert_sklearn(
            model,
            initial_types=initial_type,
            target_opset=opset_version
        )

    logger.info("✓ Model converted to ONNX successfully")
    return onnx_model


def validate_onnx_model(onnx_model_path: str, n_features: int) -> bool:
    """
    Validate the exported ONNX model by checking it and running a dummy inference.

    Returns:
        True if validation passes
    """
    logger.info("Validating ONNX model...")

    # Check model structure
    model = onnx.load(onnx_model_path)
    onnx.checker.check_model(model)
    logger.info("  ✓ ONNX model structure is valid")

    # Run dummy inference with onnxruntime
    try:
        import onnxruntime as ort

        session = ort.InferenceSession(onnx_model_path)
        input_name = session.get_inputs()[0].name
        dummy_input = np.random.randn(1, n_features).astype(np.float32)

        outputs = session.run(None, {input_name: dummy_input})
        logger.info(f"  ✓ ONNX inference test passed (output shape: {[o.shape for o in outputs]})")
        return True
    except Exception as e:
        logger.warning(f"  ⚠ ONNX runtime validation failed (model may still be valid): {e}")
        return False


def save_outputs(
    onnx_model: onnx.ModelProto,
    model_type: str,
    n_features: int,
    opset_version: int,
    best_params: Optional[dict],
    output_dir: str = "/opt/ml/processing/output"
):
    """Save the ONNX model and export metadata."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Save ONNX model
    onnx_path = output_dir / "model.onnx"
    onnx.save_model(onnx_model, str(onnx_path))
    onnx_size = onnx_path.stat().st_size
    logger.info(f"✓ ONNX model saved to {onnx_path} ({onnx_size / 1024 / 1024:.2f} MB)")

    # Validate
    validate_onnx_model(str(onnx_path), n_features)

    # Save metadata
    metadata = {
        'model_type': model_type,
        'n_features': n_features,
        'opset_version': opset_version,
        'onnx_file': 'model.onnx',
        'onnx_size_bytes': onnx_size,
        'onnx_ir_version': onnx_model.ir_version,
        'best_params': best_params,
    }

    metadata_path = output_dir / "export_metadata.json"
    with open(metadata_path, 'w') as f:
        json.dump(metadata, f, indent=2, default=str)
    logger.info(f"✓ Export metadata saved to {metadata_path}")


def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
    """Main execution function."""
    s3_model_dir = config["s3_model_dir"]
    opset_version = config.get("opset_version", 15)

    try:
        logger.info("=" * 80)
        logger.info("ONNX Model Export")
        logger.info("=" * 80)

        # Download model artifacts from S3
        model_json_path, model_pkl_path, best_params = download_model_artifacts(s3_model_dir)

        # Load model
        model, model_type, n_features = load_model(model_json_path, model_pkl_path, best_params)

        if n_features <= 0:
            raise ValueError(
                f"Could not determine feature count from model (got {n_features}). "
                "Ensure the model was trained with the TrainRandomForest step."
            )

        # Convert to ONNX
        onnx_model = convert_to_onnx(model, model_type, n_features, opset_version)

        # Save outputs
        save_outputs(onnx_model, model_type, n_features, opset_version, best_params, output_dir)

        logger.info("=" * 80)
        logger.info("ONNX export completed successfully!")
        logger.info("=" * 80)

    except Exception as e:
        logger.error(f"Error during ONNX export: {str(e)}", exc_info=True)
        raise
