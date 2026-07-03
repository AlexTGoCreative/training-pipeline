from __future__ import annotations

from typing import Dict, Any, TYPE_CHECKING
import logging

from .base import Pipeline
from ..step.sagemaker_mixin import SageMakerStepMixin

if TYPE_CHECKING:
    from sagemaker.workflow.pipeline import Pipeline as AWSSageMakerPipeline
    from sagemaker.workflow.pipeline_context import PipelineSession

logger = logging.getLogger(__name__)


class SageMakerPipeline(Pipeline):
    """Pipeline that executes steps as SageMaker Processing jobs.

    Lifecycle::

        pipeline = SageMakerPipeline(name, role, image_uri)
        pipeline.add(step_a).add(step_b)
        pipeline.build()
        pipeline.upsert()
        pipeline.execute()
    """

    def add(self, step) -> 'SageMakerPipeline':
        """Add a step that supports SageMaker execution.

        Raises:
            TypeError: If the step does not include
                :class:`~training_pipeline.step.sagemaker_mixin.SageMakerStepMixin`.
        """
        if not isinstance(step, SageMakerStepMixin):
            raise TypeError(
                f"Step '{step.name}' ({type(step).__name__}) does not support "
                "SageMaker execution. Add SageMakerStepMixin to its class."
            )
        return super().add(step)

    def __init__(
        self,
        name: str,
        role: str,
        image_uri: str = None,
        sagemaker_session: PipelineSession = None,
    ):
        """Initialise a SageMaker pipeline.

        Args:
            name: Pipeline name (used as the SageMaker Pipeline name).
            role: IAM role ARN for SageMaker execution.
            image_uri: Docker image URI used by every remote step.
            sagemaker_session: Optional pre-configured
                :class:`PipelineSession`.  A default session is created
                when *None*.
        """
        super().__init__(name)
        self._role = role
        self._image_uri = image_uri

        if sagemaker_session is None:
            from sagemaker.workflow.pipeline_context import PipelineSession
            sagemaker_session = PipelineSession()

        self._session = sagemaker_session
        self._pipeline: AWSSageMakerPipeline | None = None

    @property
    def role(self) -> str:
        return self._role

    @property
    def image_uri(self) -> str | None:
        return self._image_uri

    @property
    def sagemaker_session(self) -> PipelineSession:
        return self._session

    # -- lifecycle ----------------------------------------------------

    def build(self) -> AWSSageMakerPipeline:
        """Compile steps into a SageMaker Pipeline definition.

        Dependencies are derived from the DAG built by :meth:`add` and
        :meth:`rebase`.  Steps with no mutual dependency will run in
        parallel on SageMaker.

        Returns:
            The underlying :class:`sagemaker.workflow.pipeline.Pipeline`.

        Raises:
            ValueError: If no steps have been added or the DAG has a
                cycle.
        """
        from sagemaker.workflow.pipeline import Pipeline as AWSSageMakerPipeline

        if not self._steps:
            raise ValueError("Pipeline must have at least one step")

        # Validate the DAG
        self._topo_sort()

        # Map pipeline step → SageMaker ProcessingStep so we can wire
        # depends_on from the DAG edges.
        sm_step_map: dict = {}
        pipeline_steps = []

        for layer in self._topo_sort():
            for step in layer:
                dep_steps = self.get_dependencies(step)
                sm_depends = [sm_step_map[d] for d in dep_steps] or None

                sm_step = step.get_pipeline_step(
                    role=self._role,
                    image_uri=self._image_uri,
                    sagemaker_session=self._session,
                    depends_on=sm_depends,
                )
                sm_step_map[step] = sm_step
                pipeline_steps.append(sm_step)

        self._pipeline = AWSSageMakerPipeline(
            name=self._name,
            steps=pipeline_steps,
            sagemaker_session=self._session,
        )
        return self._pipeline

    def upsert(self) -> Dict[str, Any]:
        """Create or update the pipeline definition in SageMaker.

        Raises:
            RuntimeError: If :meth:`build` has not been called yet.
        """
        if not self._pipeline:
            raise RuntimeError(
                "Pipeline has not been built yet — call build() first"
            )
        return self._pipeline.upsert(role_arn=self._role)

    def execute(self, **kwargs) -> Any:
        """Start the SageMaker pipeline execution.

        Raises:
            RuntimeError: If :meth:`build` and :meth:`upsert` have not
                been called.
        """
        if not self._pipeline:
            raise RuntimeError(
                "Pipeline has not been built/upserted yet — "
                "call build() and upsert() first"
            )

        logger.info("Starting SageMaker pipeline '%s'", self._name)
        return self._pipeline.start(**kwargs)
