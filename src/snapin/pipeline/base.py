from __future__ import annotations

from abc import ABC, abstractmethod
from collections import defaultdict, deque
from pathlib import Path
from typing import List, Dict, Set, Any, TYPE_CHECKING
import logging

if TYPE_CHECKING:
    from ..step.step import SnapinStep

logger = logging.getLogger(__name__)


class SnapinPipeline(ABC):
    """Abstract base for all Snapin pipeline variants.

    Provides step management via a **directed acyclic graph** (DAG):

    * :meth:`add` — append a step that depends on the current *head(s)*.
    * :meth:`rebase` — move the *head* back to a previously-added step
      so that subsequent :meth:`add` calls create a parallel branch.
    * :meth:`join` — converge multiple branches so the next :meth:`add`
      depends on **all** of them.

    Example — sequential::

        pipeline.add(step_a).add(step_b).add(step_c)
        # A → B → C

    Example — parallel branches from A::

        pipeline.add(step_a)
        pipeline.add(step_b)       # A → B
        pipeline.add(step_f)       # A → B → F
        pipeline.rebase(step_a)
        pipeline.add(step_c)       # A → C  (parallel to B)
        pipeline.add(step_d)       # A → C → D
        pipeline.add(step_e)       # A → C → D → E

    Example — fan-out / fan-in (join)::

        pipeline.add(step_a)
        pipeline.add(step_b)       # A → B
        pipeline.rebase(step_a)
        pipeline.add(step_c)       # A → C  (parallel to B)
        pipeline.join(step_b, step_c)
        pipeline.add(step_d)       # B,C → D  (waits for both)

    ``build`` / ``execute`` are enforced by the ABC contract.  The
    default ``handle_artifacts`` and ``cleanup`` implementations are
    **no-ops** — subclasses opt-in by overriding them.
    """

    def __init__(self, name: str):
        self._name = name
        self._steps: List[SnapinStep] = []
        # DAG edges: step → set of steps it depends on
        self._deps: Dict[SnapinStep, List[SnapinStep]] = {}
        # Current head(s) — the step(s) that the next add() will depend on.
        # Usually a single-element list; becomes multi-element after join().
        self._heads: List[SnapinStep] = []

    @property
    def name(self) -> str:
        return self._name

    # -- step management -----------------------------------------------

    def add(self, step: 'SnapinStep') -> 'SnapinPipeline':
        """Append a step that depends on the current head(s).

        The step becomes the new (sole) head so that subsequent
        ``add()`` calls chain sequentially from it.

        Returns:
            *self* for fluent chaining.
        """
        logger.info("Adding step '%s' to %s", step.name, self.__class__.__name__)
        self._steps.append(step)
        self._deps[step] = list(self._heads)
        self._heads = [step]
        return self

    def rebase(self, step: 'SnapinStep') -> 'SnapinPipeline':
        """Move the head pointer back to *step*.

        Subsequent :meth:`add` calls will depend on *step* instead of
        the current tail, creating a parallel branch.

        Args:
            step: A step that was previously added to this pipeline.

        Returns:
            *self* for fluent chaining.

        Raises:
            ValueError: If *step* is not in the pipeline.
        """
        if step not in self._deps:
            raise ValueError(
                f"Step '{step.name}' is not in pipeline '{self._name}'. "
                "You can only rebase to a step that was already added."
            )
        logger.info(
            "Rebasing pipeline '%s' to step '%s'",
            self._name, step.name,
        )
        self._heads = [step]
        return self

    def join(self, *steps: 'SnapinStep') -> 'SnapinPipeline':
        """Converge multiple branches into a single head.

        After calling ``join(step_x, step_y)``, the next :meth:`add`
        will create a step that depends on **both** *step_x* and
        *step_y*, effectively merging parallel branches.

        Args:
            *steps: Two or more steps that were previously added to
                this pipeline.

        Returns:
            *self* for fluent chaining.

        Raises:
            ValueError: If fewer than two steps are given, or any step
                is not in the pipeline.
        """
        if len(steps) < 2:
            raise ValueError(
                "join() requires at least two steps to converge."
            )
        for s in steps:
            if s not in self._deps:
                raise ValueError(
                    f"Step '{s.name}' is not in pipeline '{self._name}'. "
                    "You can only join steps that were already added."
                )
        step_names = ", ".join(s.name for s in steps)
        logger.info(
            "Joining pipeline '%s' at steps [%s]",
            self._name, step_names,
        )
        self._heads = list(steps)
        return self

    # -- DAG helpers ---------------------------------------------------

    def _topo_sort(self) -> List[List['SnapinStep']]:
        """Topological sort grouped into layers of independent steps.

        Each layer is a list of steps whose dependencies are fully
        satisfied by earlier layers.  Steps within the same layer can
        execute in parallel.

        Returns:
            A list of layers, where each layer is a list of steps.

        Raises:
            ValueError: If the graph contains a cycle.
        """
        # Build adjacency structures
        in_degree: Dict[SnapinStep, int] = {s: 0 for s in self._steps}
        dependents: Dict[SnapinStep, List[SnapinStep]] = defaultdict(list)

        for step, deps in self._deps.items():
            in_degree[step] = len(deps)
            for dep in deps:
                dependents[dep].append(step)

        # BFS layer-by-layer
        queue = deque(s for s, d in in_degree.items() if d == 0)
        layers: List[List[SnapinStep]] = []

        while queue:
            layer = list(queue)
            queue.clear()
            layers.append(layer)
            for step in layer:
                for child in dependents[step]:
                    in_degree[child] -= 1
                    if in_degree[child] == 0:
                        queue.append(child)

        scheduled = sum(len(layer) for layer in layers)
        if scheduled != len(self._steps):
            raise ValueError(
                f"Pipeline '{self._name}' contains a cycle — "
                f"scheduled {scheduled}/{len(self._steps)} steps"
            )

        return layers

    def get_dependencies(self, step: 'SnapinStep') -> List['SnapinStep']:
        """Return the direct dependencies of *step*.

        Returns:
            A (possibly empty) list of steps that *step* depends on.
        """
        return list(self._deps.get(step, []))

    # -- abstract lifecycle --------------------------------------------

    @abstractmethod
    def build(self) -> Any:
        """Compile / validate the pipeline.  Must be called before
        :meth:`execute`."""

    @abstractmethod
    def execute(self, **kwargs) -> Any:
        """Run the pipeline."""

    # -- artifact hooks (override in subclasses) -----------------------

    def handle_artifacts(self, step: 'SnapinStep', output_dir: Path) -> None:
        """Post-execution hook for persisting step outputs.

        The base implementation is a **no-op**.  Override in subclasses
        to upload, copy, or otherwise persist the artifacts produced by
        a step.

        Args:
            step: The step that just finished executing.
            output_dir: Directory containing the step's output files.
        """

    def cleanup(self, step: 'SnapinStep', output_dir: Path) -> None:
        """Post-artifact hook for removing temporary output files.

        The base implementation is a **no-op**.  Override in subclasses
        to delete output directories after artifacts have been
        persisted elsewhere.

        Args:
            step: The step whose outputs should be cleaned up.
            output_dir: Directory to remove.
        """