"""Model comparison (AB testing) for SageMaker Pipeline."""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict
from datetime import datetime, timezone

from common.s3 import download_from_s3

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def load_metrics(s3_dir: str) -> Dict[str, Any]:
    """Download and parse metrics.json from an inference output directory."""
    metrics_path = s3_dir.rstrip("/") + "/metrics.json"
    local = Path("/tmp") / f"metrics_{hash(s3_dir) & 0xFFFFFFFF}.json"
    local.parent.mkdir(parents=True, exist_ok=True)

    logger.info(f"Downloading metrics from {metrics_path}")
    download_from_s3(metrics_path, str(local))

    with open(local) as f:
        return json.load(f)


def compare_models(
    metrics_a: Dict[str, Any],
    metrics_b: Dict[str, Any],
    metric_name: str,
    minimum_delta: float,
) -> Dict[str, Any]:
    """Compare two metric sets and determine the winner.

    Model B (challenger) wins only if it beats model A (champion) by
    at least ``minimum_delta`` on the chosen metric.  Otherwise model A
    is retained as the winner (conservative approach).
    """
    val_a = metrics_a.get(metric_name)
    val_b = metrics_b.get(metric_name)

    if val_a is None or val_b is None:
        logger.warning(
            f"Metric '{metric_name}' missing in one or both models "
            f"(A={val_a}, B={val_b}). Defaulting winner to model_a."
        )
        winner = "model_a"
        reason = f"metric '{metric_name}' unavailable for comparison"
    elif val_b > val_a + minimum_delta:
        winner = "model_b"
        reason = (
            f"{metric_name}: B ({val_b:.6f}) > A ({val_a:.6f}) + "
            f"delta ({minimum_delta})"
        )
    elif val_a > val_b + minimum_delta:
        winner = "model_a"
        reason = (
            f"{metric_name}: A ({val_a:.6f}) > B ({val_b:.6f}) + "
            f"delta ({minimum_delta})"
        )
    else:
        winner = "model_a"
        reason = (
            f"{metric_name}: difference ({abs(val_a - val_b):.6f}) "
            f"within delta ({minimum_delta}). Keeping champion (A)."
        )

    return {
        "winner": winner,
        "reason": reason,
        "comparison_metric": metric_name,
        "minimum_delta": minimum_delta,
        "model_a_value": val_a,
        "model_b_value": val_b,
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
    s3_metrics_a = config["s3_metrics_a"]
    s3_metrics_b = config["s3_metrics_b"]
    comparison_config = config["config"]

    metric_name: str = comparison_config.get("metric_name", "f1")
    minimum_delta: float = comparison_config.get("minimum_delta", 0.0)
    compare_all: list = comparison_config.get("compare_metrics", [
        "accuracy", "f1", "precision", "recall", "roc_auc",
    ])

    logger.info("=" * 60)
    logger.info("MODEL COMPARISON (AB TEST)")
    logger.info("=" * 60)
    logger.info(f"  Model A (champion): {s3_metrics_a}")
    logger.info(f"  Model B (challenger): {s3_metrics_b}")
    logger.info(f"  Decision metric:    {metric_name}")
    logger.info(f"  Minimum delta:      {minimum_delta}")

    # -- Load metrics --
    metrics_a = load_metrics(s3_metrics_a)
    metrics_b = load_metrics(s3_metrics_b)

    name_a = metrics_a.get("model_name", "model_a")
    name_b = metrics_b.get("model_name", "model_b")

    # -- Side-by-side comparison for all metrics --
    side_by_side = {}
    for m in compare_all:
        va = metrics_a.get(m)
        vb = metrics_b.get(m)
        if va is not None and vb is not None:
            side_by_side[m] = {
                "model_a": round(va, 6),
                "model_b": round(vb, 6),
                "diff": round(vb - va, 6),
                "winner": "model_b" if vb > va else ("model_a" if va > vb else "tie"),
            }

    # -- Decision --
    decision = compare_models(metrics_a, metrics_b, metric_name, minimum_delta)

    # -- Build report --
    report = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "model_a": {
            "name": name_a,
            "source": s3_metrics_a,
            "model_dir": metrics_a.get("model_dir", ""),
            "model_type": metrics_a.get("model_type", ""),
            "total_samples": metrics_a.get("total_samples", 0),
        },
        "model_b": {
            "name": name_b,
            "source": s3_metrics_b,
            "model_dir": metrics_b.get("model_dir", ""),
            "model_type": metrics_b.get("model_type", ""),
            "total_samples": metrics_b.get("total_samples", 0),
        },
        "decision": decision,
        "side_by_side": side_by_side,
        "full_metrics_a": metrics_a,
        "full_metrics_b": metrics_b,
    }

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    with open(output_dir / "comparison_report.json", "w") as f:
        json.dump(report, f, indent=2)
    logger.info("Saved comparison_report.json")

    # -- Log summary --
    logger.info(f"\n{'=' * 60}")
    logger.info("COMPARISON RESULTS")
    logger.info(f"{'=' * 60}")
    logger.info(f"  {name_a} (A) vs {name_b} (B)")
    logger.info(f"")
    for m, vals in side_by_side.items():
        marker = " <--" if vals["winner"] == "model_b" else (" -->" if vals["winner"] == "model_a" else "")
        logger.info(
            f"  {m:12s}  A={vals['model_a']:.4f}  B={vals['model_b']:.4f}  "
            f"diff={vals['diff']:+.4f}{marker}"
        )
    logger.info(f"")
    logger.info(f"  WINNER: {decision['winner']} ({decision['reason']})")
    logger.info(f"{'=' * 60}")
