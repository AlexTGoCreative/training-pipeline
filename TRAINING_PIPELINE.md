# AGATHA PE/XGBoost Training — End-to-End Walkthrough

This document explains how this repo is actually used to train AGATHA's
PE malware classifier: what each of the 10 pipeline steps does, how the
Docker image is built (including compiling the native `argus-fe`/
`argus-parser` feature extractor from source), and how everything is wired
together into a single SageMaker Pipeline run. For the general
framework/API reference (builders, steps, the DAG API), see
[`README.md`](README.md) — this file is about *this specific pipeline*,
end to end.

## Contents

- [The 10 steps](#the-10-steps)
- [The native feature extractor](#the-native-feature-extractor)
- [The Docker image](#the-docker-image)
- [Wiring it together (`pipeline.py`)](#wiring-it-together-pipelinepy)
- [Data source](#data-source)
- [Running a real training job](#running-a-real-training-job)
- [Gotchas encountered running this for real](#gotchas-encountered-running-this-for-real)

## The 10 steps

```
                    ExtractFeatures
                           |
                     FilterFeatures
                      /            \
         GenerateStatistics       HPTuning (fresh Optuna study)
                 |                    |
          PlotStatistics       HPTuningWarmStart (resumes the study)
                                      |
                                  TrainModel
                                /     |      \
                  ShapExplainability OnnxExport EvalModel (test-set metrics)
```

| # | Step | What it does | Key outputs |
|---|---|---|---|
| 1 | **ExtractFeatures** | Downloads clean + malicious samples from S3 (two labels, `instance_per_label=True` runs each on its own EC2 instance in parallel) and runs the native extractor over each file, in a subprocess per file so a parser segfault only kills that one file. | `<label>/features.parquet`, `<label>/metadata.json` |
| 2 | **FilterFeatures** | Merges both labels' parquet files, drops duplicates/conflicting-label rows, replaces inf/NaN, drops low-variance/highly-correlated columns. | `features.parquet` |
| 3 | **GenerateStatistics** | Per-feature statistics (min/max/mean/std/percentiles/…) grouped by label. | `statistics.json` |
| 4 | **PlotStatistics** | Renders (3) as PNGs — bar charts, heatmaps, percentile curves. | `plots/*.png` |
| 5 | **HPTuning** | Fresh Optuna study (`TPESampler`, cross-validated objective, `--n-trials` trials). Never touches the test set. | `best_params.json`, `tuning_history.json`, `study.pkl` |
| 6 | **HPTuningWarmStart** | Downloads (5)'s `study.pkl`, enqueues its best params as the next trial (so the study re-checks the known-good point before exploring further), then runs `--n-warm-trials` more trials *on the same study* — a refinement pass, not a second cold search. | `best_params.json`, `tuning_history.json`, `study.pkl` |
| 7 | **TrainModel** | Downloads (6)'s `best_params.json`, trains the final model on train+val. No tuning, no test-set access. | `model/model.json` + `model/model.pkl`, `metrics/feature_importance.csv`, `metrics/train_params.json` |
| 8 | **ShapExplainability** | SHAP `TreeExplainer` on a sample of the filtered data (beeswarm + bar summary plots), plus native XGBoost weight/gain/cover importance. | `shap_values.parquet`, `shap_summary_*.png` |
| 9 | **OnnxExport** | Converts the trained model to ONNX. | `model.onnx` |
| 10 | **EvalModel** | Reproduces the *exact same* held-out test partition as steps 5–7 (same `test_size`/`val_size`/`random_state` over the same input — the split is deterministic, so no split artifact needs to be passed between steps) and evaluates the trained model against it. | `metrics/test_results.json`, `plots/confusion_matrix.png` |

Splitting tuning → training → evaluation into three steps (instead of one
monolithic "train" step that tunes, trains, and evaluates in one script)
means each can be re-run independently: re-tune without re-extracting,
re-train with manually-picked params without touching Optuna, or
re-evaluate (different metrics, different plots) without paying to
re-train. This mirrors how `ShapExplainability`/`OnnxExport` are already
separate post-training steps rather than being bolted onto `TrainModel`.

All four of `HPTuning`/`HPTuningWarmStart`/`TrainModel`/`EvalModel` must
be given the **same** `test_size`/`val_size`/`random_state` (`pipeline.py`
does this automatically) — `sklearn.model_selection.train_test_split` is
deterministic given the same inputs and seed, so every step reconstructs
an identical train/val/test partition without anyone needing to pass
index arrays around.

## The native feature extractor

The whole point of this pipeline is to train on the **exact same features
AGATHA's runtime engine computes** — not a generic stand-in feature set —
so the extractor used here is the real `argus-fe`/`argus-parser` Rust
crates (the same ones `argus-engine` links against), wrapped in Python via
`ctypes`.

- **Source of truth**: `argus-engine/ext/argus-fe/` (a git submodule, itself
  depending on the nested `argus-engine/ext/argus-fe/ext/argus-parser/`).
- **Vendored copy**: `training-pipeline/vendor/argus-fe/` — a snapshot of
  just the source needed to build (`Cargo.toml`, `Cargo.lock`, `src/`, and
  the nested `ext/argus-parser/` the same way), **excluding** `target/`
  build artifacts and VCS metadata. Vendored rather than referenced
  directly because the Docker build context needs the source physically
  present under `training-pipeline/`.
- **Re-sync after any `argus-fe`/`argus-parser` change**:
  ```bash
  SRC="../argus-engine/ext/argus-fe"
  DST="vendor/argus-fe"
  rm -rf "$DST" && mkdir -p "$DST/ext/argus-parser"
  cp "$SRC/Cargo.toml" "$SRC/Cargo.lock" "$DST/"
  cp -r "$SRC/src/." "$DST/src/"
  cp "$SRC/ext/argus-parser/Cargo.toml" "$SRC/ext/argus-parser/Cargo.lock" \
     "$SRC/ext/argus-parser/build.rs" "$DST/ext/argus-parser/"
  cp -r "$SRC/ext/argus-parser/src/." "$DST/ext/argus-parser/src/"
  ```
  Then rebuild the Docker image (below) — Docker's layer cache means this
  only recompiles Rust when `vendor/argus-fe/` actually changed.
- **No special Cargo features needed.** `argus-fe`'s `Cargo.toml` default
  features (`["diagnostics"]`) are sufficient — confirmed by reading its
  `Cargo.toml`/`c_api.rs`: this crate has zero dependency on the
  `hyperlink_sdk` or `extractor_diagnostics` Cargo features. Those are a
  concern of the full `argus-engine` binary build (`cargo xtask
  build-package --hyperlink-sdk --extractor-diagnostics`), not this
  standalone FE/parser library — building the extractor for training
  needs plain `cargo build --release`.
- **The ctypes bridge**: `training-pipeline/extractors/pe_argus_fe/__init__.py`.
  Uses the buffer-copy C API (`argus_extractor_copy_values`/
  `argus_extractor_copy_feature_name`) rather than the raw-pointer
  accessors, since the raw `get_feature_name` hands back a pointer into a
  Rust `&str` that isn't guaranteed NUL-terminated — unsafe to read via
  ctypes as a C string. Also auto-detects zlib-compressed input (SOREL-20M
  ships its malicious binaries individually zlib-compressed; our
  self-harvested clean corpus is raw PE bytes) by checking magic bytes, so
  the same extractor works transparently for both labels.
- **Validate before trusting a full run**: pull one real clean file and
  one real malicious file, run the extractor directly inside the built
  image:
  ```bash
  MSYS_NO_PATHCONV=1 docker run --rm -v "<dir with samples>:/samples" \
    training-pipeline:latest python -c "
  from pe_argus_fe import pe_extractor
  pe_extractor.init()
  print(len(pe_extractor.extract('/samples/some_clean_file')))
  print(len(pe_extractor.extract('/samples/some_malicious_file')))
  "
  ```
  Both should print the same feature count (538 as of this writing) with
  no errors.

## The Docker image

One multi-stage `Dockerfile` at the repo root builds a single image used
by **every** processing step (SageMaker doesn't need per-step images —
`training_pipeline.common.runner` is uploaded and invoked per step
regardless of what's baked into the image):

```dockerfile
# Stage 1: compile the native extractor from source
FROM rust:slim-bookworm AS fe-builder
RUN apt-get update -qq && apt-get install -y -qq clang
ENV CARGO_PROFILE_RELEASE_LTO=off
ENV CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
WORKDIR /build/argus-fe
COPY vendor/argus-fe/ .
RUN cargo build --release

# Stage 2: the training-pipeline Python package + baked-in extractor
FROM python:3.11-slim-bookworm
COPY pyproject.toml /opt/training-pipeline/
COPY src /opt/training-pipeline/src
COPY README.md /opt/training-pipeline/
RUN pip install --no-cache-dir "/opt/training-pipeline[ml]"
COPY extractors/pe_argus_fe/__init__.py /opt/extractors/pe_argus_fe/__init__.py
COPY --from=fe-builder /build/argus-fe/target/release/libargus_fe.so \
     /opt/extractors/pe_argus_fe/libargus_fe.so
ENV PYTHONPATH="/opt/extractors:${PYTHONPATH}"
```

Why this shape:

- **Two stages** so the Rust toolchain (and its ~100s compile time) never
  ends up in the final image, and so the Python-dependency layer
  (`pip install .[ml]` — xgboost, optuna, shap, onnx tooling,
  matplotlib/seaborn, sagemaker SDK — a couple of minutes) and the Rust
  layer cache independently. Changing `src/` doesn't force a Rust
  recompile and vice versa.
- **The extractor is baked into the image at a fixed `PYTHONPATH` location**
  (`/opt/extractors`) rather than shipped as a per-run `additional_inputs`
  artifact. This was a deliberate change from an earlier iteration of this
  project (an older `agatha-training` repo's `snapin` framework shipped
  the extractor as a lightweight per-step upload alongside a generic
  image) — baking it into the image instead means the image itself is
  the reproducible unit: whatever `argus-fe` commit produced the `.so` is
  exactly what every step in a given run used, with no risk of an
  `additional_inputs` path pointing at a stale local build.
- **`CARGO_PROFILE_RELEASE_LTO=off` / `CODEGEN_UNITS=16`** trade a bit of
  runtime codegen optimization for a much faster build (the crate's own
  `Cargo.toml` release profile defaults to `lto="fat", codegen-units=1`,
  which is slower to compile) — irrelevant to correctness, and extraction
  speed is dominated by subprocess-spawn overhead per file anyway, not
  native code optimization level.
- **`clang` is required** in the builder stage — the `lief` crate (PE/PDF
  parsing) needs it to build.

### Build and push

```bash
cd training-pipeline
docker build -t training-pipeline:latest .
aws ecr get-login-password --region us-west-2 | \
    docker login --username AWS --password-stdin <account-id>.dkr.ecr.us-west-2.amazonaws.com
docker tag training-pipeline:latest <account-id>.dkr.ecr.us-west-2.amazonaws.com/training-pipeline:latest
docker push <account-id>.dkr.ecr.us-west-2.amazonaws.com/training-pipeline:latest
```

## Wiring it together (`pipeline.py`)

`build_pipeline(args)` in `pipeline.py` assembles all 10 steps and wires
the DAG using the fluent `add`/`rebase`/`join` API
(`training_pipeline/pipeline/base.py`):

```python
pipeline.add(extract_step)
pipeline.add(filter_step)

pipeline.add(stats_step)          # FilterFeatures -> GenerateStatistics
pipeline.add(plot_step)           #                -> PlotStatistics

pipeline.rebase(filter_step)      # back to FilterFeatures for the 2nd branch
pipeline.add(hp_tuning_step)      # FilterFeatures -> HPTuning
pipeline.add(hp_warm_step)        #               -> HPTuningWarmStart
pipeline.add(train_step)          #               -> TrainModel

pipeline.join(train_step, filter_step)   # ShapExplainability needs both
pipeline.add(shap_step)

pipeline.rebase(train_step)
pipeline.add(onnx_step)           # OnnxExport only needs the model

pipeline.join(train_step, filter_step)   # EvalModel needs both, same as Shap
pipeline.add(eval_step)
```

Each step's S3 output path is a static, deterministic string
(`get_s3_output_path()`, derived from `s3_output` + step name — not a
dynamic SageMaker `Properties` reference), so downstream builders are
just pointed at the upstream step's `get_s3_output_path()` directly, e.g.:

```python
hp_tuning_output = hp_tuning_step.get_s3_output_path()
hp_warm_config = (
    HPTuningWarmStartBuilder()
    .s3_study_dir(hp_tuning_output)      # reads hp_tuning_step's study.pkl
    .s3_input_data(filter_output)
    ...
)
```

Because these are plain strings rather than `Properties`, SageMaker
doesn't automatically infer step ordering from matching paths — that's
what the explicit `join()`/`rebase()`/`add()` calls above are for. Get the
DAG wiring wrong and a step could be scheduled before the data it reads
actually exists.

`--instance-type` (default heavy steps: `ExtractFeatures`, `HPTuning`,
`HPTuningWarmStart`, `TrainModel`) and `--light-instance-type` (default
`FilterFeatures`, `GenerateStatistics`, `PlotStatistics`,
`ShapExplainability`, `OnnxExport`, `EvalModel`) let you size compute
per tier without a flag per step.

## Data source

This specific run reads:

- **Clean** (self-harvested PE corpus): `s3://agatha-pe-training-<account>/clean-files/`,
  filtered to the canonical set via `hashlists/clean.json`.
- **Malicious**: streamed directly from SOREL-20M's public bucket
  (`s3://sorel-20m/09-DEC-2020/binaries/`, individually zlib-compressed —
  handled transparently by the extractor), filtered to a balanced subset
  via `hashlists/malicious.json`.

Both use the **hashlist mode** (`--s3-clean-hashlist`/
`--s3-malicious-hashlist`) rather than plain prefix listing, since neither
file lake should be consumed in its entirety — `clean-files/` is already
exactly the intended corpus, but SOREL-20M contains far more samples than
should go into a single balanced training run. See
[`README.md`'s Data layout section](README.md#data-layout) for the
general mechanism.

## Running a real training job

**Always run `pipeline.py` from inside a Linux container, never native
Windows Python.** The SageMaker SDK has (at least) one unpatched bug where
uploading nested local directories via `ProcessingInput` bakes a literal
backslash into the S3 key on Windows, corrupting the directory structure
once it lands in the Linux processing container.

```bash
MSYS_NO_PATHCONV=1 docker run --rm \
  -v "$PWD:/workspace" \
  -v "$HOME/.aws:/root/.aws:ro" \
  -w /workspace \
  -e AWS_REGION=us-west-2 \
  training-pipeline:latest \
  bash -c "pip install -q pytz && python pipeline.py \
    --mode sagemaker \
    --role arn:aws:iam::<account>:role/agatha-pe-training-sagemaker-role \
    --image-uri <account>.dkr.ecr.us-west-2.amazonaws.com/training-pipeline:latest \
    --s3-clean-uri s3://agatha-pe-training-<account>/clean-files/ \
    --s3-clean-hashlist s3://agatha-pe-training-<account>/hashlists/clean.json \
    --s3-malicious-uri s3://sorel-20m/09-DEC-2020/binaries/ \
    --s3-malicious-hashlist s3://agatha-pe-training-<account>/hashlists/malicious.json \
    --hashlist-json-path _id \
    --s3-output s3://agatha-pe-training-<account>/training-pipeline-runs/full-run/ \
    --extractor-module pe_argus_fe --extractor-name pe_extractor \
    --pipeline-name agatha-pe-training-pipeline-full \
    --instance-per-label --extract-instance-count 2 --batch-size 250 --volume-size 50 \
    --instance-type ml.t3.xlarge --light-instance-type ml.t3.large \
    --model-type xgboost --label-type binary \
    --n-trials 10 --n-warm-trials 10 --cv-folds 5 \
    --execute"
```

Note the container runs `training-pipeline:latest` itself (the same image
pushed to ECR) rather than a bare `python:3.11-slim` + fresh
`pip install -e ".[ml]"` — reusing the already-built image means only the
tiny `pytz` package needs installing before submission, instead of the
full `[ml]` extra (xgboost/shap/matplotlib/onnx/…) every single time.

Track the run:

```bash
aws sagemaker list-pipeline-execution-steps \
  --pipeline-execution-arn <arn-from-"Started execution"-log-line> \
  --region us-west-2 \
  --query "PipelineExecutionSteps[].[StepName,StepStatus]" --output text
```

## Gotchas encountered running this for real

- **`upsert()` takes roughly one minute per step** (the SDK resolves each
  `ProcessingStep`'s definition somewhat slowly) — a 10-step pipeline
  takes ~8–10 minutes just to submit, before any actual compute starts.
  This is normal, not a hang. It printed a `WARNING - Popping out
  'ProcessingJobName'...` line per step as a visible heartbeat.
- **One observed multi-minute stall during `upsert()`** turned out to be a
  transient network hiccup (a half-open TCP connection in `CLOSE_WAIT`
  with unread data), not a reproducible bug — a plain retry succeeded
  cleanly. If a submission genuinely hangs for 5+ minutes past where prior
  runs completed, kill and retry once before investigating further.
- **Each SageMaker Processing job cold-starts in ~3–5 minutes** (image
  pull + container start) even for a tiny smoke-test workload — don't
  read "no status change yet" as a problem until well past that.
- **Fresh AWS accounts default every `ml.*` Processing-job quota to 0**
  except whatever a support case happens to have approved — check
  `aws service-quotas list-service-quotas --service-code sagemaker` before
  assuming an instance type is usable. On this account, only
  `ml.t3.medium/large/xlarge` had non-zero quota.
- **`extract_features.py`'s per-label `metadata.json` used to always
  report `"total_samples": 0`** — two bugs stacked: it read a
  `feature_builder.features` attribute that never existed (the real
  attribute is `.data`), and it read it *after* calling `.export()`,
  which resets the builder's internal list to empty as a side effect.
  Fixed by capturing `len(feature_builder.data)` before calling
  `.export()`. Harmless (metadata-only), but worth knowing if older run
  outputs show `total_samples: 0` despite real data having flowed
  through — check the `features.parquet` row count instead of trusting
  that field for those runs.
- **Near-perfect held-out test accuracy is expected, not a bug**, given
  how this corpus is constructed: clean samples are self-harvested,
  mostly digitally-signed package-manager binaries; malicious samples come
  from SOREL-20M. The two classes come from very different distributions,
  so high separability on this specific held-out split doesn't by itself
  say anything about generalization to malware designed to look benign.
