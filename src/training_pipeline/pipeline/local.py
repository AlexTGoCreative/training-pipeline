from __future__ import annotations

import logging

from .base import Pipeline
from ..step.local_mixin import LocalStepMixin

logger = logging.getLogger(__name__)


class LocalPipeline(Pipeline):
    """Pipeline that runs steps on the local machine.

    Steps within the same DAG layer (no mutual dependencies) are
    executed sequentially in insertion order.  Use
    :meth:`~training_pipeline.pipeline.base.Pipeline.rebase` to create
    parallel branches — the topological sort will schedule
    independent branches in the same layer.

    This pipeline performs **no artifact management** by default —
    outputs remain in the local directory.  For automatic S3 uploads
    use :class:`~training_pipeline.pipeline.s3_local.S3LocalPipeline`.

    Lifecycle::

        pipeline = LocalPipeline("local-run")
        pipeline.add(step_a).add(step_b)
        pipeline.rebase(step_a)
        pipeline.add(step_c)           # runs in parallel with step_b
        pipeline.build()
        pipeline.execute()
    """

    def add(self, step) -> 'LocalPipeline':
        """Add a step that supports local execution.

        Raises:
            TypeError: If the step does not include
                :class:`~training_pipeline.step.local_mixin.LocalStepMixin`.
        """
        if not isinstance(step, LocalStepMixin):
            raise TypeError(
                f"Step '{step.name}' ({type(step).__name__}) does not support "
                "local execution. Add LocalStepMixin to its class."
            )
        return super().add(step)

    def build(self) -> None:
        """Validate the pipeline and compute the execution plan.

        Raises:
            ValueError: If no steps have been added or the DAG has a
                cycle.
        """
        if not self._steps:
            raise ValueError("Pipeline must have at least one step")

        layers = self._topo_sort()
        total_layers = len(layers)
        parallel_steps = sum(1 for l in layers if len(l) > 1)

        logger.info(
            "LocalPipeline '%s' ready: %d step(s), %d layer(s)%s",
            self._name,
            len(self._steps),
            total_layers,
            f" ({parallel_steps} parallel)" if parallel_steps else "",
        )

    # -- execution -----------------------------------------------------

    def execute(self, **kwargs) -> None:
        """Run the pipeline layer-by-layer.

        Steps within the same layer are independent.  They are executed
        sequentially here (local subprocess), but subclasses could
        override this to run them concurrently.

        For each step the lifecycle is:

        1. ``step.run_locally()`` — pure computation
        2. ``self.handle_artifacts(step, output_dir)`` — no-op by default
        3. ``self.cleanup(step, output_dir)`` — no-op by default

        Raises:
            ValueError: If no steps have been added.
        """
        if not self._steps:
            raise ValueError("Pipeline must have at least one step")

        layers = self._topo_sort()

        logger.info(
            "Executing %d step(s) in %d layer(s) for '%s'",
            len(self._steps), len(layers), self._name,
        )

        for layer_idx, layer in enumerate(layers, 1):
            step_names = ", ".join(s.name for s in layer)
            logger.info(
                "Layer %d/%d [%d step(s)]: %s",
                layer_idx, len(layers), len(layer), step_names,
            )
            for step in layer:
                logger.info("Running step: '%s'", step.name)
                output_dir = step.run_locally()
                self.handle_artifacts(step, output_dir)
                self.cleanup(step, output_dir)

        logger.info("All %d step(s) completed", len(self._steps))