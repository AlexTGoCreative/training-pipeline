"""Universal entry-point for training-pipeline processing scripts.

This is the **only** script that deals with ``sys.path`` manipulation,
logging setup, config loading, and output-directory creation.  Every
step's entry script becomes a plain module that exposes::

    def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
        ...

The runner is invoked with two arguments::

    python runner.py --module step.extract_features.extract_features \\
                     --config /tmp/config.json

It is used internally by :class:`~training_pipeline.step.local_mixin.LocalStepMixin`
and :class:`~training_pipeline.step.sagemaker_mixin.SageMakerStepMixin` — step
developers never need to call it directly.
"""
from __future__ import annotations

import argparse
import importlib
import logging
import os
import sys
from pathlib import Path

# ── path setup (the ONE place this happens) ──────────────────────────

_SAGEMAKER_ROOT = "/opt/ml/processing"


def _setup_paths() -> None:
    """Ensure ``step.*``, ``common.*``, and user packages are importable."""
    if os.path.exists(_SAGEMAKER_ROOT):
        # SageMaker container — common/ and step/ are uploaded here by
        # get_inputs().  Custom additional_inputs land here too.
        if _SAGEMAKER_ROOT not in sys.path:
            sys.path.insert(0, _SAGEMAKER_ROOT)
    else:
        # Local execution — the training_pipeline package root (parent of
        # common/ and step/) is set via PYTHONPATH by LocalStepMixin, but
        # we also derive it from __file__ as a belt-and-suspenders fallback.
        pkg_root = str(Path(__file__).resolve().parents[1])  # common/ → training_pipeline/
        if pkg_root not in sys.path:
            sys.path.insert(0, pkg_root)


# ── output directory ─────────────────────────────────────────────────

def _get_output_dir() -> str:
    """Return the canonical output directory (created if needed)."""
    if os.path.exists(_SAGEMAKER_ROOT):
        d = os.path.join(_SAGEMAKER_ROOT, "output")
    else:
        d = os.path.join(".", "local_processing_output", "output")
    os.makedirs(d, exist_ok=True)
    return d


# ── logging ──────────────────────────────────────────────────────────

def _setup_logging() -> logging.Logger:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
    )
    return logging.getLogger("training_pipeline.runner")


# ── main ─────────────────────────────────────────────────────────────

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="training-pipeline step runner")
    parser.add_argument(
        "--module",
        required=True,
        help="Dotted module path (e.g. step.extract_features.extract_features)",
    )
    parser.add_argument(
        "--config",
        required=True,
        help="Path to JSON config (local file or s3:// URI).",
    )
    return parser.parse_args(argv)


def run(argv: list[str] | None = None) -> None:
    """Bootstrap paths, load config, import the step module, call ``main()``."""
    _setup_paths()

    logger = _setup_logging()
    args = _parse_args(argv)

    logger.info("runner: module=%s  config=%s", args.module, args.config)

    # load config (import after path setup so common.config is reachable)
    from common.config import load_config_from_path  # noqa: E402

    config = load_config_from_path(args.config)
    output_dir = _get_output_dir()

    # import the step module and call main(config, output_dir, logger)
    logger.info("runner: importing %s", args.module)
    module = importlib.import_module(args.module)

    if not hasattr(module, "main"):
        raise AttributeError(
            f"Module '{args.module}' has no main() function. "
            f"Step entry scripts must define: "
            f"def main(config: dict, output_dir: str, logger: logging.Logger) -> None"
        )

    logger.info("runner: calling %s.main()", args.module)
    module.main(config, output_dir, logger)
    logger.info("runner: step completed successfully")


if __name__ == "__main__":
    run()
