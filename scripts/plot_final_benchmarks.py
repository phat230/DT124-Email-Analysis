"""Render the DT124 experiment summary as two publication figures (Matplotlib)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter


def plot_solvers(output: Path, pairs: list[dict]) -> None:
    fig, ax = plt.subplots(figsize=(7, 2.8), layout="constrained")
    for index, run in enumerate(pairs):
        gd = run["models"]["gradient_descent"]["fit_wall_seconds"]
        lbfgs = run["models"]["lbfgs"]["fit_wall_seconds"]
        ax.plot([lbfgs, gd], [index, index], color="#c2cbd2", linewidth=2)
        ax.scatter(gd, index, color="#ad521b", marker="s", s=46, zorder=3,
                   label="Gradient descent" if index == 0 else None)
        ax.scatter(lbfgs, index, color="#126782", s=46, zorder=3,
                   label="L-BFGS" if index == 0 else None)
        ax.annotate(f"{gd:.2f}", (gd, index), xytext=(7, 0), textcoords="offset points", va="center")
        ax.annotate(f"{lbfgs:.2f}", (lbfgs, index), xytext=(-7, 0), textcoords="offset points",
                    ha="right", va="center")
    ax.set_xscale("log")
    ax.set_xticks([0.2, 0.5, 1, 2, 5, 10, 20])
    ax.xaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value:g}"))
    ax.set_xlim(0.15, 23)
    ax.set_ylim(len(pairs) - 0.5, -0.5)
    ax.set_yticks(range(len(pairs)), [f"Seed {run['seed']}" for run in pairs])
    ax.set_xlabel("Thời gian huấn luyện (giây, thang log)")
    ax.set_title("Ba cặp chạy với cùng hàm mục tiêu L2")
    ax.grid(axis="x", alpha=0.25)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.28), ncols=2, frameon=False)
    fig.savefig(output / "solver-fit-times.png", dpi=240)
    plt.close(fig)


def plot_classification(output: Path, rows: list[dict]) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(7.35, 3.2), sharey=True, layout="constrained")
    names = ("baseline", "previous_variant", "variant_fixed_threshold", "variant")
    labels = ("Luật", "v1", "v2\n0,5", "v2\nchọn ngưỡng")
    seeds = sorted({row["seed"] for row in rows})
    by_seed_and_name = {(row["seed"], row["model"]): row for row in rows}
    colors = ("#126782", "#ad521b", "#4e5839")
    markers = ("o", "s", "^")
    for ax, metric, title in zip(
        axes, ("f1_synthetic_positive", "average_precision"), ("F1 lớp dương giả lập", "Average precision")
    ):
        for seed, color, marker in zip(seeds, colors, markers):
            ax.plot(range(len(names)), [by_seed_and_name[seed, name][metric] for name in names],
                    marker=marker, markersize=5, color=color, label=f"Seed {seed}", linewidth=1.25)
        ax.set_xticks(range(len(names)), labels)
        ax.set_ylim(0, 1)
        ax.set_title(title)
        ax.grid(axis="y", alpha=0.25)
    handles, legend_names = axes[0].get_legend_handles_labels()
    fig.legend(handles, legend_names, loc="outside lower center", ncols=3, frameon=False)
    fig.savefig(output / "synthetic-cv-metrics.png", dpi=240)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_directory", type=Path)
    args = parser.parse_args()
    output = args.run_directory
    summary = json.loads((output / "experiment_summary.json").read_text(encoding="utf-8"))
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 10,
        "axes.spines.top": False, "axes.spines.right": False,
    })
    plot_solvers(output, summary["controlled_solver"]["pairs"])
    plot_classification(output, summary["synthetic_cv"]["rows_by_seed_and_model"])


if __name__ == "__main__":
    main()
