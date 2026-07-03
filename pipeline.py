#!/usr/bin/env python3
"""
Malware-detection model training pipeline — SageMaker entrypoint.

This script assembles the six training-pipeline steps into a single
directed-acyclic-graph pipeline and either upserts + executes it as an
AWS SageMaker Pipeline, or runs it step-by-step on the local machine
for development (uploading each step's output to S3 so the next step
can consume it, exactly like SageMaker would).

Pipeline graph::

                    ExtractFeatures
                           |
                     FilterFeatures
                      /            \\
         GenerateStatistics       HPTuning (fresh Optuna study)
                 |                    |
          PlotStatistics       HPTuningWarmStart (resumes the study)
                                      |
                                  TrainModel
                                /     |      \\
                  ShapExplainability OnnxExport EvalModel (test-set metrics)

Data source
-----------
Samples are read directly from two S3 locations — no separate hash-list
manifest required:

* ``--s3-clean-uri``      s3://bucket/prefix/ containing clean files
* ``--s3-malicious-uri``  s3://bucket/prefix/ containing malicious files

Every object found under each prefix is treated as one sample (its
filename is used as the sample identifier).

Usage
-----
Run on SageMaker (builds, upserts and starts a SageMaker Pipeline)::

    python pipeline.py \\
        --mode sagemaker \\
        --role arn:aws:iam::123456789012:role/SageMakerExecutionRole \\
        --image-uri 123456789012.dkr.ecr.us-east-1.amazonaws.com/training-pipeline:latest \\
        --s3-clean-uri s3://my-bucket/samples/clean/ \\
        --s3-malicious-uri s3://my-bucket/samples/malicious/ \\
        --s3-output s3://my-bucket/pipeline-runs/2026-07-03/ \\
        --extractor-module features.pe --extractor-name pe_extractor \\
        --execute

Run every step locally as a subprocess, uploading each step's output to
S3 so the next step can read it (useful for development before paying
for SageMaker Processing jobs)::

    python pipeline.py --mode s3-local \\
        --s3-clean-uri s3://my-bucket/samples/clean/ \\
        --s3-malicious-uri s3://my-bucket/samples/malicious/ \\
        --s3-output s3://my-bucket/pipeline-runs/dev/ \\
        --extractor-module features.pe --extractor-name pe_extractor

Note: every processing script reads its input strictly from S3, so
there is no "fully offline" mode — pick ``sagemaker`` or ``s3-local``.

See README.md for the full walkthrough of what each step does and how
to configure it.
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

# Allow running straight out of a checkout without `pip install -e .`.
_SRC = Path(__file__).resolve().parent / "src"
if _SRC.exists() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from training_pipeline.builders import (
    EvalModelBuilder,
    ExtractFeaturesBuilder,
    FilterFeaturesBuilder,
    GenerateStatisticsBuilder,
    HPTuningBuilder,
    HPTuningWarmStartBuilder,
    OnnxExportBuilder,
    PlotStatisticsBuilder,
    ShapExplainabilityBuilder,
    TrainModelBuilder,
)
from training_pipeline.pipeline import S3LocalPipeline, SageMakerPipeline
from training_pipeline.step.eval_model import EvalModelStep
from training_pipeline.step.extract_features import ExtractFeaturesStep
from training_pipeline.step.filter_features import FilterFeaturesStep
from training_pipeline.step.generate_statistics import GenerateStatisticsStep
from training_pipeline.step.hp_tuning import HPTuningStep
from training_pipeline.step.hp_tuning_warm_start import HPTuningWarmStartStep
from training_pipeline.step.onnx_export import OnnxExportStep
from training_pipeline.step.plot_statistics import PlotStatisticsStep
from training_pipeline.step.shap_explainability import ShapExplainabilityStep
from training_pipeline.step.train_model import TrainModelStep

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger("training_pipeline.pipeline_entrypoint")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Build and run the malware-detection training pipeline.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )

    p.add_argument(
        "--mode", choices=["sagemaker", "s3-local"], default="sagemaker",
        help="Where to execute the pipeline: a real SageMaker Pipeline, or "
             "a local run whose steps upload outputs to S3 between stages.",
    )

    # -- data source ----------------------------------------------------
    p.add_argument("--s3-clean-uri", required=True,
                   help="S3 prefix containing clean sample files (the file lake — every object "
                        "here is treated as a sample unless --s3-clean-hashlist narrows it down).")
    p.add_argument("--s3-malicious-uri", required=True,
                   help="S3 prefix containing malicious sample files (the file lake — every object "
                        "here is treated as a sample unless --s3-malicious-hashlist narrows it down).")
    p.add_argument("--s3-clean-hashlist", default=None,
                   help="Optional S3 URI of a JSON hash-list manifest selecting which objects "
                        "under --s3-clean-uri belong to the clean label (e.g. a curated subset "
                        "of a much larger bucket). Omit to use every object under the prefix.")
    p.add_argument("--s3-malicious-hashlist", default=None,
                   help="Optional S3 URI of a JSON hash-list manifest selecting which objects "
                        "under --s3-malicious-uri belong to the malicious label. Required when "
                        "--s3-malicious-uri points at a public dataset (e.g. SOREL-20M) that "
                        "contains far more samples than should be pulled into this run.")
    p.add_argument("--hashlist-json-path", default="_id",
                   help="Dot-notation JSON path to the hash array within each hashlist file.")
    p.add_argument("--extractor-module", required=True, help="Python module path of the feature extractor (e.g. 'features.pe').")
    p.add_argument("--extractor-name", required=True, help="Extractor variable name within --extractor-module (e.g. 'pe_extractor').")
    p.add_argument("--extractor-input", action="append", default=[],
                   help="Local directory containing the extractor package, uploaded as an "
                        "additional SageMaker input. Repeatable.")
    p.add_argument("--batch-size", type=int, default=100, help="Files downloaded/extracted per batch.")
    p.add_argument("--instance-per-label", action="store_true",
                   help="Run feature extraction for each label on its own instance, in parallel.")
    p.add_argument("--extract-instance-count", type=int, default=1,
                   help="Instance count for the ExtractFeatures step (use with --instance-per-label, "
                        "typically set to the number of labels, i.e. 2).")

    # -- output -----------------------------------------------------------
    p.add_argument("--s3-output", required=True, help="Base S3 prefix for every step's output.")

    # -- pipeline / SageMaker infra ---------------------------------------
    p.add_argument("--pipeline-name", default="malware-detection-training", help="SageMaker Pipeline name.")
    p.add_argument("--role", default=None, help="IAM role ARN for SageMaker execution (required for --mode sagemaker).")
    p.add_argument("--image-uri", default=None, help="Docker image URI for the processing steps (required for --mode sagemaker).")
    p.add_argument("--instance-type", default="ml.m5.xlarge",
                   help="EC2 instance type for the heavy steps (ExtractFeatures, TrainModel).")
    p.add_argument("--light-instance-type", default=None,
                   help="EC2 instance type for the lighter steps (FilterFeatures, GenerateStatistics, "
                        "PlotStatistics, ShapExplainability, OnnxExport). Defaults to --instance-type.")
    p.add_argument("--volume-size", type=int, default=10, help="EBS volume size (GB) for every processing step.")

    # -- model training -----------------------------------------------------
    p.add_argument("--model-type", default="xgboost", choices=["xgboost", "random_forest", "extra_trees", "gradient_boosting"])
    p.add_argument("--label-type", default="binary", choices=["binary", "multiclass", "soft"])
    p.add_argument("--n-trials", type=int, default=30,
                   help="Number of fresh Optuna trials run by the HPTuning step.")
    p.add_argument("--n-warm-trials", type=int, default=10,
                   help="Number of additional trials run by HPTuningWarmStart on top of "
                        "the HPTuning step's study (enqueues its best params first).")
    p.add_argument("--cv-folds", type=int, default=5, help="Cross-validation folds used during tuning.")
    p.add_argument("--onnx-opset", type=int, default=15, help="ONNX opset version for model export.")

    # -- execution ---------------------------------------------------------
    p.add_argument("--execute", action="store_true", help="After upserting, start a SageMaker Pipeline execution (--mode sagemaker only).")

    return p.parse_args(argv)


def build_pipeline(args: argparse.Namespace):
    """Assemble every step and wire the DAG. Returns an unbuilt pipeline.

    Both supported modes (``sagemaker`` and ``s3-local``) persist every
    step's output to S3, so downstream steps always read their input
    from an S3 URI — the graph wiring below is identical in both modes.
    """

    light_instance_type = args.light_instance_type or args.instance_type

    def step_kwargs(instance_type, **extra):
        """Shared kwargs for a step."""
        return dict(s3_output=args.s3_output, instance_type=instance_type,
                    volume_size=args.volume_size, **extra)

    # -- 1. Extract features directly from the two sample buckets -------
    extract_builder = ExtractFeaturesBuilder(
        extractor_module=args.extractor_module,
        extractor_name=args.extractor_name,
        batch_size=args.batch_size,
    )
    if args.s3_clean_hashlist:
        extract_builder.add_label(
            name="clean", s3_hashlist=args.s3_clean_hashlist,
            json_path=args.hashlist_json_path, label_value=0,
            s3_file_lake=args.s3_clean_uri,
        )
    else:
        extract_builder.add_label_from_prefix(name="clean", s3_uri=args.s3_clean_uri, label_value=0)
    if args.s3_malicious_hashlist:
        extract_builder.add_label(
            name="malicious", s3_hashlist=args.s3_malicious_hashlist,
            json_path=args.hashlist_json_path, label_value=1,
            s3_file_lake=args.s3_malicious_uri,
        )
    else:
        extract_builder.add_label_from_prefix(name="malicious", s3_uri=args.s3_malicious_uri, label_value=1)
    extract_config = extract_builder.instance_per_label(args.instance_per_label).build()

    extract_step = ExtractFeaturesStep(
        name="ExtractFeatures",
        config=extract_config,
        additional_inputs=args.extractor_input,
        instance_count=args.extract_instance_count,
        **step_kwargs(args.instance_type),
    )

    # -- 2. Filter / clean the extracted feature table -------------------
    extract_output = extract_step.get_s3_output_path()
    filter_config = (
        FilterFeaturesBuilder()
        .s3_input_data(extract_output)
        .replace_inf()
        .replace_nan()
        .drop_duplicates()
        .drop_conflicting_labels()
        .drop_low_variance()
        .drop_correlated()
        .build()
    )
    filter_step = FilterFeaturesStep(name="FilterFeatures", config=filter_config, **step_kwargs(light_instance_type))
    filter_output = filter_step.get_s3_output_path()

    # -- 3. Generate + plot statistics on the filtered data --------------
    stats_config = (
        GenerateStatisticsBuilder.all_stats()
        .s3_input_data(filter_output)
        .label("clean", 0)
        .label("malicious", 1)
        .build()
    )
    stats_step = GenerateStatisticsStep(name="GenerateStatistics", config=stats_config, **step_kwargs(light_instance_type))
    stats_output = stats_step.get_s3_output_path()

    plot_config = PlotStatisticsBuilder.all_plots().s3_input_stats(stats_output).build()
    plot_step = PlotStatisticsStep(name="PlotStatistics", config=plot_config, **step_kwargs(light_instance_type))

    # -- 4. Tune hyperparameters with Optuna (fresh study) ----------------
    hp_tuning_config = (
        HPTuningBuilder()
        .s3_input_data(filter_output)
        .model_type(args.model_type)
        .label_type(args.label_type)
        .n_trials(args.n_trials)
        .cv_folds(args.cv_folds)
        .build()
    )
    hp_tuning_step = HPTuningStep(name="HPTuning", config=hp_tuning_config, **step_kwargs(args.instance_type))
    hp_tuning_output = hp_tuning_step.get_s3_output_path()

    # -- 5. Warm-start from that study for a refined search ---------------
    hp_warm_config = (
        HPTuningWarmStartBuilder()
        .s3_study_dir(hp_tuning_output)
        .s3_input_data(filter_output)
        .model_type(args.model_type)
        .label_type(args.label_type)
        .n_trials(args.n_warm_trials)
        .cv_folds(args.cv_folds)
        .build()
    )
    hp_warm_step = HPTuningWarmStartStep(name="HPTuningWarmStart", config=hp_warm_config, **step_kwargs(args.instance_type))
    hp_warm_output = hp_warm_step.get_s3_output_path()

    # -- 6. Train the final model with the tuned hyperparameters ----------
    train_config = (
        TrainModelBuilder()
        .s3_input_data(filter_output)
        .s3_params(hp_warm_output.rstrip("/") + "/best_params.json")
        .model_type(args.model_type)
        .label_type(args.label_type)
        .build()
    )
    train_step = TrainModelStep(name="TrainModel", config=train_config, **step_kwargs(args.instance_type))
    train_output = train_step.get_s3_output_path()

    # -- 7. Explain the trained model with SHAP --------------------------
    shap_config = (
        ShapExplainabilityBuilder.default()
        .s3_model_dir(train_output)
        .s3_input_data(filter_output)
        .build()
    )
    shap_step = ShapExplainabilityStep(name="ShapExplainability", config=shap_config, **step_kwargs(light_instance_type))

    # -- 8. Export the trained model to ONNX -----------------------------
    onnx_config = OnnxExportBuilder().s3_model_dir(train_output).opset_version(args.onnx_opset).build()
    onnx_step = OnnxExportStep(name="OnnxExport", config=onnx_config, **step_kwargs(light_instance_type))

    # -- 9. Evaluate the trained model on the held-out test partition -----
    eval_config = (
        EvalModelBuilder()
        .s3_model_dir(train_output)
        .s3_input_data(filter_output)
        .model_type(args.model_type)
        .label_type(args.label_type)
        .build()
    )
    eval_step = EvalModelStep(name="EvalModel", config=eval_config, **step_kwargs(light_instance_type))

    # -- wire the DAG -----------------------------------------------------
    #
    #                    ExtractFeatures
    #                           |
    #                     FilterFeatures
    #                      /            \
    #         GenerateStatistics       HPTuning
    #                 |                    |
    #          PlotStatistics       HPTuningWarmStart
    #                                      |
    #                                  TrainModel
    #                                /     |      \
    #                  ShapExplainability OnnxExport EvalModel
    pipeline_cls = {
        "sagemaker": SageMakerPipeline,
        "s3-local": S3LocalPipeline,
    }[args.mode]

    pipeline_kwargs = dict(name=args.pipeline_name)
    if args.mode == "sagemaker":
        pipeline_kwargs.update(role=args.role, image_uri=args.image_uri)
    pipeline = pipeline_cls(**pipeline_kwargs)

    pipeline.add(extract_step)
    pipeline.add(filter_step)

    pipeline.add(stats_step)
    pipeline.add(plot_step)

    pipeline.rebase(filter_step)
    pipeline.add(hp_tuning_step)
    pipeline.add(hp_warm_step)
    pipeline.add(train_step)

    pipeline.join(train_step, filter_step)
    pipeline.add(shap_step)

    pipeline.rebase(train_step)
    pipeline.add(onnx_step)

    pipeline.join(train_step, filter_step)
    pipeline.add(eval_step)

    return pipeline


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)

    if args.mode == "sagemaker" and (not args.role or not args.image_uri):
        raise SystemExit("--role and --image-uri are required for --mode sagemaker")

    logger.info("Building pipeline '%s' in '%s' mode", args.pipeline_name, args.mode)
    pipeline = build_pipeline(args)
    pipeline.build()

    if args.mode == "sagemaker":
        logger.info("Upserting SageMaker Pipeline '%s'", args.pipeline_name)
        pipeline.upsert()
        if args.execute:
            logger.info("Starting SageMaker Pipeline execution")
            execution = pipeline.execute()
            logger.info("Started execution: %s", execution.arn)
        else:
            logger.info("Pipeline upserted. Re-run with --execute to start a run.")
    else:
        pipeline.execute()


if __name__ == "__main__":
    main()
