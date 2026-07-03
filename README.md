# Training Pipeline

A malware-detection model training pipeline: pull labeled samples straight
from S3, extract features, clean/filter them, profile them statistically,
train a tree-ensemble classifier with automated hyperparameter tuning
(Optuna), explain it (SHAP), and export it to ONNX for production
inference. Runs identically as an **AWS SageMaker Pipeline** or as local
processes during development.

## Contents

- [How it works](#how-it-works)
- [Pipeline steps](#pipeline-steps)
- [Data layout](#data-layout)
- [Installation](#installation)
- [Running the pipeline](#running-the-pipeline)
- [Using the library directly](#using-the-library-directly)
- [Repository layout](#repository-layout)
- [Extending the pipeline](#extending-the-pipeline)

## How it works

The pipeline is built from three layers:

1. **Builders** (`training_pipeline.builders`) — fluent config builders.
   One builder per step; calling `.build()` returns the plain JSON-serializable
   `dict` that gets handed to the step's processing script. Builders never
   touch S3 or run anything — they just assemble configuration.

2. **Steps** (`training_pipeline.step`) — a `Step` (identity + config) mixed
   with `SageMakerStepMixin` (compiles into a SageMaker `ProcessingStep`,
   uploads its config to S3, declares S3 inputs/outputs) and/or
   `LocalStepMixin` (runs the same processing script as a local subprocess).
   Every built-in step supports both.

3. **Pipelines** (`training_pipeline.pipeline`) — a DAG of steps.
   `SageMakerPipeline` compiles the DAG into a real AWS SageMaker Pipeline;
   `S3LocalPipeline` runs every step as a local subprocess, uploading each
   step's output to S3 so the next step can read it — a cheap way to
   validate the whole pipeline before touching SageMaker.

Each step's actual processing logic is a plain script that exposes:

```python
def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
    ...
```

`training_pipeline.common.runner` is the single universal entry point that
loads the config (from a local path or an `s3://` URI), sets up `sys.path`,
and calls `main()`. This is what actually runs inside the SageMaker
Processing container, and what `LocalStepMixin` shells out to locally — step
authors never touch it directly.

### The DAG

`pipeline.py` at the repo root wires the six steps into this graph:

```
                 ExtractFeatures
                        |
                  FilterFeatures
                   /            \
      GenerateStatistics         TrainModel  (Optuna-tuned)
              |                   /       \
       PlotStatistics   ShapExplainability   OnnxExport
```

`GenerateStatistics`/`PlotStatistics` and `TrainModel` run in parallel
branches off `FilterFeatures`. `ShapExplainability` depends on both
`TrainModel` (for the trained model) and `FilterFeatures` (for the data to
explain); `OnnxExport` only needs the trained model.

Pipelines are built with a small fluent DAG API (`add`, `rebase`, `join`) —
see `training_pipeline/pipeline/base.py` for the full API and more examples.

## Pipeline steps

| Step | Builder | Script | Purpose |
|---|---|---|---|
| **ExtractFeatures** | `ExtractFeaturesBuilder` | `extract_features.py` | Reads sample files straight from S3 (clean bucket + malicious bucket) and runs a user-provided feature extractor over each one, producing a labeled feature table. |
| **FilterFeatures** | `FilterFeaturesBuilder` | `filter_features.py` | Cleans the feature table: drop duplicates/conflicting labels, replace inf/NaN, drop low-variance or highly-correlated columns, feature selection (mutual information / RF importance), train/val/test split. |
| **GenerateStatistics** | `GenerateStatisticsBuilder` | `generate_statistics.py` | Computes per-feature statistics (min/max/mean/std/percentiles/…) grouped by label — clean vs. malicious vs. overall. |
| **PlotStatistics** | `PlotStatisticsBuilder` | `plot_statistics.py` | Renders the statistics above as bar charts, heatmaps and percentile-curve plots (PNG). |
| **TrainModel** | `TrainModelBuilder` | `train_model.py` | Trains a tree-ensemble classifier (`xgboost`, `random_forest`, `extra_trees`, or `gradient_boosting`) with hyperparameters tuned by **Optuna** (TPE sampler, cross-validated objective). |
| **ShapExplainability** | `ShapExplainabilityBuilder` | `shap_explainability.py` | Computes SHAP values for the trained model (beeswarm / bar summary plots) plus native XGBoost feature importance. |
| **OnnxExport** | `OnnxExportBuilder` | `onnx_export.py` | Converts the trained model to ONNX (via `onnxmltools` for XGBoost, `skl2onnx` for sklearn models) for portable inference. |

Every step's config is produced by its builder — see each builder's
module docstring (`src/training_pipeline/builders/*.py`) for a runnable
usage example.

### Hyperparameter tuning (Optuna)

`TrainModel` always tunes before training: `training_pipeline/step/train_model/tuning.py`
runs an Optuna study (`TPESampler`, cross-validated objective per
`--cv-folds`) for `--n-trials` trials, then trains the final model with the
best parameters found. The full trial history and best parameters are saved
alongside the model (`tuning_history.json`, `best_params.json`) so a run is
always reproducible and inspectable. New model types can be added via
`training_pipeline.step.train_model.models.register_model` — see
[Extending the pipeline](#extending-the-pipeline).

## Data layout

Samples are read **directly from two S3 locations** — no separate hash-list
manifest is required:

```
s3://your-bucket/samples/clean/        <- every object here is a clean sample
s3://your-bucket/samples/malicious/    <- every object here is a malicious sample
```

Each file's name is used as its sample identifier (e.g. a SHA-256 hash).
`ExtractFeaturesBuilder.add_label_from_prefix(...)` wires this up:

```python
from training_pipeline.builders import ExtractFeaturesBuilder

config = (
    ExtractFeaturesBuilder(extractor_module="features.pe", extractor_name="pe_extractor")
    .add_label_from_prefix(name="clean", s3_uri="s3://your-bucket/samples/clean/", label_value=0)
    .add_label_from_prefix(name="malicious", s3_uri="s3://your-bucket/samples/malicious/", label_value=1)
    .build()
)
```

If you already maintain a JSON hash-list manifest per label instead, use
`add_label(...)` (see the builder's docstring) — both styles can be mixed
across labels in the same run.

Every downstream step communicates purely through S3 URIs: each step
declares an `s3_output` prefix, and the next step's builder is pointed at
it (`pipeline.py` shows the full wiring).

## Installation

Requires Python ≥ 3.10.

```bash
# Core package only (building/inspecting pipelines, no local execution)
pip install -e .

# + everything needed to actually run the processing steps locally
pip install -e ".[ml]"
```

The `ml` extra (scikit-learn, xgboost, optuna, shap, onnx tooling,
matplotlib/seaborn) is also what belongs in the **Docker image** used by the
SageMaker Processing jobs — see [Running on SageMaker](#on-sagemaker) below.

## Running the pipeline

`pipeline.py` at the repo root builds the full DAG above from CLI flags.

### Local dry-run (`s3-local`)

Runs every step as a local subprocess, uploading each step's output to S3
so the next step can read it — no SageMaker Processing jobs, no Docker
image required, but every step still reads/writes real S3 objects (all
processing scripts read their input strictly from S3):

```bash
pip install -e ".[ml]"

python pipeline.py --mode s3-local \
    --s3-clean-uri s3://your-bucket/samples/clean/ \
    --s3-malicious-uri s3://your-bucket/samples/malicious/ \
    --s3-output s3://your-bucket/pipeline-runs/dev/ \
    --extractor-module features.pe --extractor-name pe_extractor
```

### On SageMaker

Requires a Docker image with the package + `[ml]` extra installed, and a
SageMaker execution role with S3 + ECR permissions.

```bash
python pipeline.py --mode sagemaker \
    --role arn:aws:iam::123456789012:role/SageMakerExecutionRole \
    --image-uri 123456789012.dkr.ecr.us-east-1.amazonaws.com/training-pipeline:latest \
    --s3-clean-uri s3://your-bucket/samples/clean/ \
    --s3-malicious-uri s3://your-bucket/samples/malicious/ \
    --s3-output s3://your-bucket/pipeline-runs/2026-07-03/ \
    --extractor-module features.pe --extractor-name pe_extractor \
    --model-type xgboost --n-trials 100 \
    --execute
```

Without `--execute`, the pipeline definition is created/updated
(`upsert`) in SageMaker but not run — useful for reviewing the graph in
SageMaker Studio before starting an execution. Run `python pipeline.py
--help` for every flag (model type, label type, Optuna trial/fold counts,
ONNX opset, instance type, etc.).

A minimal Processing-job Docker image only needs Python + `pip install
.[ml]` from this repo; no custom entry point is required since
`training_pipeline.common.runner` is uploaded and invoked automatically for
every step.

### The feature extractor

`ExtractFeaturesStep` calls a user-supplied extractor — it is **not**
bundled in this repo, since feature extraction is file-format-specific
(PE, ELF, PDF, …). Implement `training_pipeline.step.extract_features.Extractor`:

```python
from training_pipeline.step.extract_features import Extractor

class PeExtractor(Extractor):
    def init(self) -> None:
        ...  # load parsers/models once

    def extract(self, input: str) -> dict[str, float] | None:
        ...  # parse the file at `input`, return {feature_name: value}

pe_extractor = PeExtractor()
```

Point `--extractor-module`/`--extractor-name` (or the builder's
`extractor_module`/`extractor_name`) at it, and pass its containing
directory via `--extractor-input` (SageMaker mode) so it gets uploaded
alongside the step.

## Using the library directly

`pipeline.py` is a reference entrypoint — for custom graphs, import the
package directly:

```python
from training_pipeline.builders import FilterFeaturesBuilder
from training_pipeline.step.filter_features import FilterFeaturesStep
from training_pipeline.pipeline import SageMakerPipeline

config = (
    FilterFeaturesBuilder()
    .s3_input_data("s3://bucket/features/")
    .replace_inf().replace_nan()
    .drop_duplicates().drop_conflicting_labels()
    .drop_correlated(threshold=0.95)
    .split(train_ratio=0.7, test_ratio=0.2, val_ratio=0.1)
    .build()
)
step = FilterFeaturesStep(name="FilterFeatures", config=config, s3_output="s3://bucket/output")

pipeline = SageMakerPipeline("my-pipeline", role="arn:aws:iam::...:role/...", image_uri="...")
pipeline.add(step)
pipeline.build()
pipeline.upsert()
pipeline.execute()
```

## Repository layout

```
pyproject.toml            # packaging + dependencies
pipeline.py                # SageMaker/local pipeline entrypoint (the DAG above)
src/training_pipeline/
    builders/               # fluent config builders, one per step
    common/
        config.py           # --config <path|s3://...> loader used by every step script
        runner.py            # universal entrypoint: loads config, imports step module, calls main()
        s3/                  # boto3 helpers (download/upload/list)
    pipeline/
        base.py              # abstract Pipeline: DAG (add/rebase/join), topo-sort
        sagemaker.py          # SageMakerPipeline — compiles the DAG into a real AWS Pipeline
        local.py              # LocalPipeline — runs steps as local subprocesses
        s3_local.py           # S3LocalPipeline — LocalPipeline + upload/cleanup per step
    step/
        base.py              # Step — identity, config, script-path resolution
        sagemaker_mixin.py    # remote execution: S3 I/O, ProcessingStep compilation
        local_mixin.py        # local execution: runs the script as a subprocess
        s3_output_mixin.py    # shared S3 output-path helpers
        extract_features/     # extractor ABC, S3 download/parse orchestration
        filter_features/
        generate_statistics/
        plot_statistics/
        train_model/          # data prep, Optuna tuning, training, evaluation, model registry
        shap_explainability/
        onnx_export/
```

## Extending the pipeline

- **New model type for `TrainModel`**: implement
  `training_pipeline.step.train_model.models.ModelConfig` and register it
  with `register_model("my_model", MyModelConfig())` before building the
  pipeline — `--model-type my_model` then works end-to-end (tuning,
  training, evaluation).
- **New feature extractor**: implement the `Extractor` ABC (see
  [above](#the-feature-extractor)) and point the extract step at it —
  no changes to the pipeline framework needed.
- **New pipeline step**: subclass `Step` plus `SageMakerStepMixin`
  and/or `LocalStepMixin`, set `script_name`/`default_name`, write a
  `main(config, output_dir, logger)` script, and add a matching builder.
  Existing steps (`src/training_pipeline/step/*/step.py`) are ~10 lines
  each and are the best template.
