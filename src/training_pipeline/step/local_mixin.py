"""Local-execution mixin for :class:`~training_pipeline.step.base.Step`."""
from __future__ import annotations

from pathlib import Path
import json
import subprocess
import sys
import logging
import os
import tempfile

logger = logging.getLogger(__name__)

#: Default directory where local steps write their output.
DEFAULT_OUTPUT_DIR = Path("./local_processing_output/output")


class LocalStepMixin:
    """Mixin that adds local subprocess execution to a Step.

    Provides ``run_locally`` so the step can be executed inside a
    :class:`~training_pipeline.pipeline.local.LocalPipeline`.

    This mixin is **pure computation** — it runs the processing script
    and returns the output directory.  Artifact upload and cleanup are
    handled by the pipeline.
    """

    def run_locally(self, output_dir: Path | None = None) -> Path:
        """Execute the processing script as a local subprocess.

        Writes the step's ``config`` to a temporary JSON file and passes
        it via ``--config <path>``.

        Args:
            output_dir: Directory where the script writes its outputs.
                Defaults to :data:`DEFAULT_OUTPUT_DIR`.

        Returns:
            The *output_dir* path so the caller (pipeline) can decide
            what to do with the produced artifacts.
        """
        output_dir = output_dir or DEFAULT_OUTPUT_DIR
        output_dir.mkdir(parents=True, exist_ok=True)

        env = os.environ.copy()
        pkg_dir = str(self._PACKAGE_DIR)
        if "PYTHONPATH" in env:
            env["PYTHONPATH"] = f"{pkg_dir}:{env['PYTHONPATH']}"
        else:
            env["PYTHONPATH"] = pkg_dir

        # Write config to a temp file
        config_fd, config_path = tempfile.mkstemp(suffix=".json", prefix=f"{self.name}_")
        try:
            with os.fdopen(config_fd, "w") as f:
                json.dump(self.config, f)

            runner = self.get_runner_path()
            step_module = self.get_step_module()
            cmd = [
                sys.executable, runner,
                "--module", step_module,
                "--config", config_path,
            ]
            logger.info(
                "Running step '%s' locally: %s --module %s --config ...",
                self.name, runner, step_module,
            )

            try:
                result = subprocess.run(
                    cmd, check=True, capture_output=True, text=True, env=env,
                )
                if result.stdout:
                    print(result.stdout)
                if result.stderr:
                    print(result.stderr, file=sys.stderr)
            except subprocess.CalledProcessError as e:
                if e.stdout:
                    print(e.stdout)
                if e.stderr:
                    print(e.stderr, file=sys.stderr)
                raise RuntimeError(
                    f"Step '{self.name}' failed with return code {e.returncode}"
                )
        finally:
            Path(config_path).unlink(missing_ok=True)

        logger.info("Step '%s' completed successfully", self.name)
        return output_dir
