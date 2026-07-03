"""Plot statistics from JSON files produced by GenerateStatisticsStep."""
from __future__ import annotations

import os
import json
import math
import logging
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import numpy as np

from common.s3 import download_from_s3

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _identify_stat_type(stat_name: str, stat_data: Any) -> str:
    """Return ``'linear'``, ``'nested'``, or ``'metadata'``."""
    if stat_name == "_metadata":
        return "metadata"
    if not isinstance(stat_data, dict) or not stat_data:
        return "metadata"
    first_val = next(iter(stat_data.values()))
    return "nested" if isinstance(first_val, dict) else "linear"


def _load_feature_names(path: str) -> Optional[Dict[str, str]]:
    """Load feature name mapping JSON (feature_N -> actual name)."""
    if not path:
        return None
    local = Path("/tmp/feature_names.json")
    if path.startswith("s3://"):
        download_from_s3(path, str(local))
        path = str(local)
    if not os.path.exists(path):
        return None
    with open(path) as f:
        data = json.load(f)
    names = data.get("feature_names", [])
    return {f"feature_{i}": n for i, n in enumerate(names)}


def _apply_name_mapping(
    stats: Dict[str, Any], mapping: Dict[str, str]
) -> Dict[str, Any]:
    """Replace ``feature_N`` keys with human names where applicable."""
    mapped: Dict[str, Any] = {}
    for stat_name, stat_data in stats.items():
        if stat_name == "_metadata" or not isinstance(stat_data, dict):
            mapped[stat_name] = stat_data
            continue
        first_key = next(iter(stat_data), None)
        if first_key and first_key.startswith("feature_"):
            mapped[stat_name] = {
                mapping.get(k, k): v for k, v in stat_data.items()
            }
        else:
            mapped[stat_name] = stat_data
    return mapped


# ---------------------------------------------------------------------------
# Plot generators  (each receives the same signature)
# ---------------------------------------------------------------------------
#
# def generator(stat_name, stat_data, output_dir, label, options, defaults):
#     ...
#
# ``stat_data``  – the dict for one statistic (e.g. stats["min"])
# ``options``    – per-plot-type options from the config
# ``defaults``   – global defaults (dpi, figure_size)

def _plot_bar_chart(
    stat_name: str,
    stat_data: Dict[str, Any],
    output_dir: str,
    label: Optional[str],
    options: Dict[str, Any],
    defaults: Dict[str, Any],
) -> None:
    """Bar chart for a linear statistic (feature -> scalar)."""
    import matplotlib.pyplot as plt

    if _identify_stat_type(stat_name, stat_data) != "linear":
        return

    features = list(stat_data.keys())
    values = [stat_data[f] for f in features]

    if all(v == 0 for v in values):
        logger.info(f"  Skipping bar_chart for {stat_name} – all zeros")
        return

    top_n = options.get("top_n", 50)
    if len(features) > top_n:
        pairs = sorted(zip(features, values), key=lambda x: abs(x[1]), reverse=True)
        features = [p[0] for p in pairs[:top_n]]
        values = [p[1] for p in pairs[:top_n]]

    dpi = options.get("dpi", defaults.get("dpi", 150))
    fig_w, fig_h = options.get("figure_size", defaults.get("figure_size", [16, 8]))

    fig, ax = plt.subplots(figsize=(fig_w, fig_h))
    x_pos = np.arange(len(features))
    colors = ["green" if v >= 0 else "red" for v in values]
    ax.bar(x_pos, values, color=colors, alpha=0.7, edgecolor="black", linewidth=0.5)

    ax.set_xlabel("Features", fontsize=12, fontweight="bold")
    ax.set_ylabel(stat_name.replace("_", " ").title(), fontsize=12, fontweight="bold")
    title = stat_name.replace("_", " ").title()
    if label:
        title += f" ({label.title()})"
    ax.set_title(title, fontsize=14, fontweight="bold", pad=20)
    ax.set_xticks(x_pos)
    ax.set_xticklabels(features, rotation=90, ha="right", fontsize=8)
    ax.grid(axis="y", alpha=0.3)

    if any(v < 0 for v in values):
        ax.axhline(y=0, color="black", linestyle="-", linewidth=1, alpha=0.5)

    pos = [v for v in values if v > 0]
    if len(pos) > 1 and max(pos) / min(pos) > 10:
        ax.set_yscale("symlog", linthresh=1.0)
        abs_vals = [abs(v) for v in values if v != 0]
        if abs_vals:
            lo = math.floor(math.log10(min(abs_vals)))
            hi = math.ceil(math.log10(max(abs_vals)))
            ticks, tick_labels = [], []
            for i in range(lo, hi + 1):
                tv = 10 ** i
                ticks.append(tv)
                if tv >= 1_000_000:
                    tick_labels.append(f"{tv / 1_000_000:.1f}M")
                elif tv >= 1_000:
                    tick_labels.append(f"{tv / 1_000:.1f}K")
                else:
                    tick_labels.append(f"{tv:.1f}")
            if any(v < 0 for v in values):
                ticks = [-t for t in reversed(ticks) if t > 0] + ticks
                tick_labels = ["-" + l for l in reversed(tick_labels)] + tick_labels
            ax.set_yticks(ticks)
            ax.set_yticklabels(tick_labels, fontsize=9)

    plt.tight_layout()
    fname = f"{stat_name}"
    if label:
        fname += f"_{label}"
    fname += ".png"
    plt.savefig(os.path.join(output_dir, fname), dpi=dpi, bbox_inches="tight")
    plt.close()
    logger.info(f"  Saved bar_chart: {fname}")


def _plot_heatmap(
    stat_name: str,
    stat_data: Dict[str, Any],
    output_dir: str,
    label: Optional[str],
    options: Dict[str, Any],
    defaults: Dict[str, Any],
) -> None:
    """Heatmap for a nested statistic (feature -> {sub_key -> value})."""
    import matplotlib.pyplot as plt

    if _identify_stat_type(stat_name, stat_data) != "nested":
        return

    features = list(stat_data.keys())
    first_feature = features[0]
    sub_keys_raw = list(stat_data[first_feature].keys())

    if sub_keys_raw and sub_keys_raw[0].startswith("p"):
        sub_keys = sorted(sub_keys_raw, key=lambda x: int(x.replace("p", "")))
    else:
        sub_keys = sorted(sub_keys_raw)

    max_features = options.get("max_features", 50)
    if len(features) > max_features:
        variances = [(f, np.var(list(stat_data[f].values()))) for f in features]
        variances.sort(key=lambda x: x[1], reverse=True)
        features = [v[0] for v in variances[:max_features]]

    matrix = np.array([[stat_data[f][sk] for f in features] for sk in sub_keys])
    log_matrix = np.log1p(matrix)
    norm_matrix = np.zeros_like(log_matrix, dtype=float)
    for col in range(log_matrix.shape[1]):
        c = log_matrix[:, col]
        mn, mx = c.min(), c.max()
        norm_matrix[:, col] = (c - mn) / (mx - mn) if mx - mn > 0 else 0.5

    cmap = options.get("cmap", "plasma")
    dpi = options.get("dpi", defaults.get("dpi", 150))
    fig_h = max(8, len(sub_keys) * 0.15)
    fig_w = max(16, len(features) * 0.4)

    fig, ax = plt.subplots(figsize=(fig_w, fig_h))
    im = ax.imshow(norm_matrix, aspect="auto", cmap=cmap, interpolation="nearest")
    ax.set_xticks(np.arange(len(features)))
    ax.set_yticks(np.arange(len(sub_keys)))
    ax.set_xticklabels(features, rotation=90, ha="right", fontsize=8)
    ax.set_yticklabels(sub_keys, fontsize=8)
    ax.set_xlabel("Features", fontsize=12, fontweight="bold")
    ax.set_ylabel("Sub-keys", fontsize=12, fontweight="bold")
    title = f"{stat_name.replace('_', ' ').title()} Distribution"
    if label:
        title += f" ({label.title()})"
    ax.set_title(title, fontsize=14, fontweight="bold", pad=20)
    cbar = plt.colorbar(im, ax=ax)
    cbar.set_label("Normalized Log-scaled Value", fontsize=10, fontweight="bold")
    plt.tight_layout()

    fname = f"{stat_name}_heatmap"
    if label:
        fname += f"_{label}"
    fname += ".png"
    plt.savefig(os.path.join(output_dir, fname), dpi=dpi, bbox_inches="tight")
    plt.close()
    logger.info(f"  Saved heatmap: {fname}")


def _plot_percentile_curves(
    stat_name: str,
    stat_data: Dict[str, Any],
    output_dir: str,
    label: Optional[str],
    options: Dict[str, Any],
    defaults: Dict[str, Any],
) -> None:
    """Normalised percentile-curve line plot."""
    import matplotlib.pyplot as plt

    if _identify_stat_type(stat_name, stat_data) != "nested":
        return

    features = list(stat_data.keys())
    first = stat_data[features[0]]
    first_keys = list(first.keys())
    if not (first_keys and first_keys[0].startswith("p")):
        return  # not percentile data

    max_features = options.get("max_features", 50)
    if len(features) > max_features:
        features = features[:max_features]

    p_keys = sorted(first.keys(), key=lambda x: int(x.replace("p", "")))
    percentiles = [int(k.replace("p", "")) for k in p_keys]

    dpi = options.get("dpi", defaults.get("dpi", 150))
    fig_w, fig_h = options.get("figure_size", defaults.get("figure_size", [16, 8]))

    fig, ax = plt.subplots(figsize=(fig_w, fig_h))
    colors = plt.cm.tab10(np.linspace(0, 1, len(features)))

    for i, feat in enumerate(features):
        vals = np.array([stat_data[feat][k] for k in p_keys])
        mn, mx = vals.min(), vals.max()
        normed = (vals - mn) / (mx - mn) if mx - mn > 0 else np.full_like(vals, 0.5)
        feat_label = feat if i < 10 else None
        ax.plot(
            percentiles, normed, marker="o", markersize=2, linewidth=2,
            label=feat_label, color=colors[i], alpha=0.7,
        )

    ax.set_xlabel("Percentile", fontsize=12, fontweight="bold")
    ax.set_ylabel("Normalized Value (0=min, 1=max per feature)", fontsize=12, fontweight="bold")
    title = f"{stat_name.replace('_', ' ').title()} Curves"
    if label:
        title += f" ({label.title()})"
    ax.set_title(title, fontsize=14, fontweight="bold", pad=20)
    ax.grid(True, alpha=0.3)
    handles, labels_legend = ax.get_legend_handles_labels()
    if labels_legend:
        legend_title = f"First 10 of {len(features)} features" if len(features) > 10 else None
        ax.legend(bbox_to_anchor=(1.05, 1), loc="upper left", fontsize=8, title=legend_title)
    ax.set_ylim(-0.05, 1.05)
    plt.tight_layout()

    fname = f"{stat_name}_curves"
    if label:
        fname += f"_{label}"
    fname += ".png"
    plt.savefig(os.path.join(output_dir, fname), dpi=dpi, bbox_inches="tight")
    plt.close()
    logger.info(f"  Saved percentile_curves: {fname}")


# ---------------------------------------------------------------------------
# Plot registry
# ---------------------------------------------------------------------------
# Maps plot-type name -> (generator_fn, applicable_stat_types)
# stat_types: "linear", "nested", or "any"

PlotGenerator = Callable[
    [str, Dict, str, Optional[str], Dict[str, Any], Dict[str, Any]], None
]

PLOT_REGISTRY: Dict[str, tuple[PlotGenerator, str]] = {
    "bar_chart":         (_plot_bar_chart,         "linear"),
    "heatmap":           (_plot_heatmap,           "nested"),
    "percentile_curves": (_plot_percentile_curves, "nested"),
}

ALL_PLOT_TYPES = list(PLOT_REGISTRY.keys())


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def _download_stats_files(s3_input: str) -> List[Path]:
    """Download all ``basic_statistics_*.json`` from an S3 prefix."""
    import boto3
    from urllib.parse import urlparse

    parsed = urlparse(s3_input)
    bucket = parsed.netloc
    prefix = parsed.path.lstrip("/")
    if not prefix.endswith("/"):
        prefix += "/"

    s3 = boto3.client("s3")
    paginator = s3.get_paginator("list_objects_v2")

    local_dir = Path("/tmp/input_stats")
    local_dir.mkdir(parents=True, exist_ok=True)
    downloaded: List[Path] = []

    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            fname = key.rsplit("/", 1)[-1]
            if fname.startswith("basic_statistics_") and fname.endswith(".json"):
                local_path = local_dir / fname
                download_from_s3(f"s3://{bucket}/{key}", str(local_path))
                downloaded.append(local_path)

    logger.info(f"Downloaded {len(downloaded)} statistics file(s)")
    return downloaded


# ---------------------------------------------------------------------------
# Core engine
# ---------------------------------------------------------------------------

def generate_plots(
    stats_files: List[Path],
    config: Dict[str, Any],
    output_base: str,
) -> None:
    """Generate all configured plots for every stats file."""
    import matplotlib
    matplotlib.use("Agg")
    import seaborn as sns
    sns.set_style("whitegrid")

    plots_cfg: Dict[str, Dict] = config.get("plots", {})
    stat_filter: List[str] = config.get("stat_filter", [])
    defaults: Dict[str, Any] = config.get("defaults", {})
    feature_names_path: Optional[str] = config.get("feature_names_path")

    name_mapping = _load_feature_names(feature_names_path)

    for stats_file in stats_files:
        fname = stats_file.name
        label = fname.replace("basic_statistics_", "").replace(".json", "")
        logger.info(f"\n{'=' * 60}")
        logger.info(f"Processing: {fname}  (label={label})")
        logger.info(f"{'=' * 60}")

        with open(stats_file) as f:
            stats: Dict[str, Any] = json.load(f)

        if name_mapping:
            stats = _apply_name_mapping(stats, name_mapping)

        plots_dir = os.path.join(output_base, "plots")
        if label and label != "all":
            plots_dir = os.path.join(plots_dir, label)
        os.makedirs(plots_dir, exist_ok=True)

        for stat_name, stat_data in stats.items():
            stype = _identify_stat_type(stat_name, stat_data)
            if stype == "metadata":
                continue
            if stat_filter and stat_name not in stat_filter:
                continue

            for plot_type, plot_options in plots_cfg.items():
                entry = PLOT_REGISTRY.get(plot_type)
                if entry is None:
                    logger.warning(f"Unknown plot type '{plot_type}' – skipping")
                    continue
                gen_fn, applicable = entry
                if applicable != "any" and applicable != stype:
                    continue
                try:
                    gen_fn(stat_name, stat_data, plots_dir, label, plot_options, defaults)
                except Exception as exc:
                    logger.error(f"Error generating {plot_type} for {stat_name}: {exc}")

    logger.info(f"\nAll plots saved under: {os.path.join(output_base, 'plots')}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(config: dict, output_dir: str, logger: logging.Logger) -> None:
    s3_input_stats = config["s3_input_stats"]
    plot_config = config["config"]

    logger.info("=" * 60)
    logger.info("PLOT STATISTICS")
    logger.info("=" * 60)
    logger.info(f"  Plot types:  {list(plot_config.get('plots', {}).keys())}")
    logger.info(f"  Stat filter: {plot_config.get('stat_filter', []) or 'all'}")
    logger.info(f"  Defaults:    {plot_config.get('defaults', {})}")

    stats_files = _download_stats_files(s3_input_stats)
    if not stats_files:
        logger.warning("No statistics files found – nothing to plot")
        return

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    generate_plots(stats_files, plot_config, str(output_dir))

    logger.info(f"\n{'=' * 60}")
    logger.info("PLOT GENERATION COMPLETE")
    logger.info(f"{'=' * 60}")
    all_pngs = list(output_dir.rglob("*.png"))
    logger.info(f"  Total plots generated: {len(all_pngs)}")
