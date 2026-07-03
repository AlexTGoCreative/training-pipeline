"""
Base SnapinStep class for Snapin pipelines.

:class:`SnapinStep` is a thin base holding identity (name, description),
config storage, and script-path resolution.  It carries **no** execution
logic and **no** output / storage configuration — those concerns live in
the mixins:

- :class:`~snapin.step.sagemaker_mixin.SageMakerStepMixin` — SageMaker
  remote execution, S3 output paths, ``get_pipeline_step``.
- :class:`~snapin.step.local_mixin.LocalStepMixin` — local subprocess
  execution via ``run_locally``.

Concrete steps inherit from :class:`SnapinStep` **plus** one or both
mixins.  Most steps need nothing more than class-variable overrides::

    class MyStep(SnapinStep, SageMakerStepMixin, LocalStepMixin):
        script_name = "my_script.py"
        default_name = "MyStep"
"""
from __future__ import annotations

from typing import Any, Dict
from pathlib import Path
import inspect
import logging
import os

logger = logging.getLogger(__name__)


class SnapinStep:
    """Base for every pipeline step.

    Holds identity (name, description), the config dict, and the script
    to execute.  Does **not** contain any execution logic — that is
    provided by mixin classes.

    Class-variable defaults
    -----------------------
    Subclasses can set these as class variables to avoid overriding
    ``__init__`` at all:

    * ``script_name`` — filename of the processing script (required).
    * ``default_name`` — step name used when none is passed to the
      constructor.
    """

    # -- overridable class defaults ------------------------------------

    #: Processing script filename (e.g. ``"extract_features.py"``).
    script_name: str = None

    #: Step name used when the caller omits *name*.
    default_name: str = "Step"

    #: Optional explicit dotted module path for the entry script
    #: (e.g. ``"custom_steps.dataset_inspector.dataset_inspector"``).
    #: When set, :meth:`get_step_module` returns this directly instead
    #: of auto-deriving the path from :attr:`script_name`.  Custom
    #: steps that live outside the ``snapin`` package should set this.
    step_module: str | None = None

    # -- internal -------------------------------------------------------

    #: Package root directory (snapin/).
    _PACKAGE_DIR = Path(__file__).resolve().parent.parent

    def __init__(
        self,
        name: str = None,
        config: Dict[str, Any] = None,
        description: str = "",
        **kwargs,
    ):
        super().__init__(**kwargs)
        self.name = name or self.default_name
        self.description = description
        self.config = config or {}

    # -- script path ---------------------------------------------------

    def get_script_path(self) -> str:
        """Return the filesystem path to the processing script.

        Resolves relative to the directory where the *concrete* child
        class is defined, so user-defined steps that live outside the
        ``snapin`` package still work.
        """
        if not self.script_name:
            raise ValueError(
                f"{self.__class__.__name__} must set script_name class variable"
            )
        child_dir = Path(inspect.getfile(self.__class__)).parent
        return str(child_dir / self.script_name)

    # -- module path ---------------------------------------------------

    def get_step_module(self) -> str:
        """Return the dotted module path for the entry script.

        If :attr:`step_module` is set, returns it directly.  Otherwise,
        auto-derives the path from :meth:`get_script_path` relative to
        :attr:`_PACKAGE_DIR`.

        Examples:
            Built-in:  ``"step.query_documentdb.query_documentdb"``
            Custom:    ``"custom_steps.dataset_inspector.dataset_inspector"``
        """
        if self.step_module:
            return self.step_module

        script = Path(self.get_script_path()).resolve()
        try:
            rel = script.relative_to(self._PACKAGE_DIR.resolve())
        except ValueError:
            raise ValueError(
                f"Cannot auto-derive step_module: script {script} is not "
                f"inside {self._PACKAGE_DIR}.  Set step_module explicitly."
            )
        return str(rel.with_suffix("")).replace(os.sep, ".")

    @classmethod
    def get_runner_path(cls) -> str:
        """Return the filesystem path to ``common/runner.py``."""
        return str(cls._PACKAGE_DIR / "common" / "runner.py")
