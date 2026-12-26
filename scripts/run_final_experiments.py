"""Run paired offline benchmarks for the DT124 report using synthetic fixtures."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import platform
import random
import statistics
import time
from collections import defaultdict
from pathlib import Path

from dt124 import evaluation, features, model
from dt124.evaluation import _file_sha256, _metrics, evaluate_labeled
from dt124.features import parse_eml
from dt124.model import LegacyLogisticRegression, LogisticRegression


SEEDS = (17, 41, 73)
FIXTURE_SEED = 124
GROUP_COUNT = 300
MESSAGES_PER_GROUP = 3
SOLVER_ROWS = 5000
SOLVER_WIDTH = 33
L2 = 0.1
# Legacy stops when its parameter update is smaller than 1e-7.
LEGACY_STEP_SIZE = 0.2
GRADIENT_TARGET = 1e-7 / LEGACY_STEP_SIZE
MAX_ITER = 1000
BOOTSTRAP_SEED = 12417
BOOTSTRAP_REPLICATES = 2000


def make_fixture(output: Path) -> tuple[Path, Path]:
    """Simulate correlated observations; no email or identifiers come from Enron."""
    rng = random.Random(FIXTURE_SEED)
    features_path = output / "synthetic_features.jsonl"
    labels_path = output / "synthetic_labels.csv"
    with features_path.open("w", encoding="utf-8", newline="\n") as features_file, \
            labels_path.open("w", encoding="utf-8", newline="") as labels_file:
        labels_writer = csv.writer(labels_file)
        labels_writer.writerow(["content_sha256", "label"])
        for group in range(GROUP_COUNT):
            # A latent group type determines the simulation label. Observable
            # metadata is sampled separately with deliberately overlapping rates.
            positive = rng.random() < 0.22
            long_host = rng.random() < (0.59 if positive else 0.19)
            long_subject = rng.random() < (0.52 if positive else 0.34)
            ip_host = rng.random() < (0.13 if positive else 0.06)
            reply_mismatch = rng.random() < (0.16 if positive else 0.08)
            group_digest = hashlib.sha256(f"synthetic-group-{group}".encode("ascii")).hexdigest()
            hostname = f"host{group}.example"
            if long_host:
                digits = rng.randint(100000, 999999)
                hostname = f"notice-{digits}.dept-{group}.mail-services.example"
            if ip_host:
                hostname = f"192.0.2.{1 + group % 254}"
            for message in range(MESSAGES_PER_GROUP):
                has_url = rng.random() < (0.83 if positive else 0.77)
                https = rng.random() < (0.55 if positive else 0.70)
                has_reply_to = rng.random() < 0.75
                recipient = f"receiver{message}@recipient.example"
                subject = f"Fixture {group}-{message}"
                if long_subject:
                    subject += " reference for the synthetic experiment status"
                lines = [
                    "From: fixture@sender.example",
                    f"To: {recipient}",
                    f"Subject: {subject}",
                    f"Message-ID: <{group}-{message}@fixture.example>",
                    "Date: Sun, 06 Dec 2026 00:00:00 +0000",
                    "Content-Type: text/plain; charset=utf-8",
                ]
                if has_reply_to:
                    reply_domain = "alternate.example" if reply_mismatch else "sender.example"
                    lines.append(f"Reply-To: fixture@{reply_domain}")
                lines.extend("Received: from relay.example by recipient.example" for _ in range(rng.randrange(4)))
                lines.extend(["", "Synthetic research fixture."])
                if has_url:
                    scheme = "https" if https else "http"
                    lines.append(f"{scheme}://{hostname}/fixture")
                data = ("\r\n".join(lines) + "\r\n").encode("ascii")
                record = parse_eml(data)
                record["thread_group_id"] = group_digest
                features_file.write(json.dumps(record, ensure_ascii=True, sort_keys=True) + "\n")
                labels_writer.writerow([record["content_sha256"], int(positive)])
    return features_path, labels_path


def solver_matrix(seed: int) -> tuple[list[list[float]], list[int]]:
    rng = random.Random(seed)
    rows = [[rng.gauss(0, 1) for _ in range(SOLVER_WIDTH)] for _ in range(SOLVER_ROWS)]
    labels = [
        int(rng.random() < 1 / (1 + math.exp(2.0 - 1.25 * row[0]))) for row in rows
    ]
    return rows, labels


def common_objective(model, rows: list[list[float]], labels: list[int]) -> tuple[float, float]:
    positive = sum(labels)
    sample_weights = [len(labels) / (2 * (positive if label else len(labels) - positive)) for label in labels]
    standardized = [
        [(value - mean) / scale for value, mean, scale in zip(row, model.means, model.scales)]
        for row in rows
    ]
    loss, gradient = LogisticRegression(l2=L2)._loss_gradient(
        standardized, labels, sample_weights, sum(sample_weights), [model.intercept, *model.weights]
    )
    return loss, max(abs(value) for value in gradient)


def compare_solvers(seed: int, order: list[str]) -> dict:
    rows, labels = solver_matrix(seed)
    # v1 divides its L2 value by n. Multiply its parameter by n to keep
    # regularization identical to v2 in this controlled comparison.
    models = {
        "gradient_descent": LegacyLogisticRegression(
            l2=L2 * len(rows), learning_rate=LEGACY_STEP_SIZE, max_iter=MAX_ITER
        ),
        "lbfgs": LogisticRegression(l2=L2, max_iter=MAX_ITER, tolerance=GRADIENT_TARGET),
    }
    measured = {}
    scores = {}
    for name in order:
        model = models[name]
        start = time.perf_counter()
        model.fit(rows, labels)
        fit_seconds = time.perf_counter() - start
        start = time.perf_counter()
        scores[name] = model.predict_proba(rows)
        predict_seconds = time.perf_counter() - start
        loss, gradient_inf_norm = common_objective(model, rows, labels)
        measured[name] = {
            "fit_wall_seconds": fit_seconds,
            "predict_wall_seconds": predict_seconds,
            "iterations": model.n_iter,
            "converged_by_common_gradient_target": gradient_inf_norm <= GRADIENT_TARGET,
            "final_objective": loss,
            "gradient_inf_norm": gradient_inf_norm,
        }
    gd, lbfgs = measured["gradient_descent"], measured["lbfgs"]
    return {
        "seed": seed,
        "model_order": order,
        "rows": len(rows),
        "columns": len(rows[0]),
        "matrix_and_labels_sha256": hashlib.sha256(
            json.dumps([rows, labels], separators=(",", ":")).encode("ascii")
        ).hexdigest(),
        "positives": sum(labels),
        "models": measured,
        "speed_ratio_gd_over_lbfgs": gd["fit_wall_seconds"] / lbfgs["fit_wall_seconds"],
        "absolute_objective_difference": abs(gd["final_objective"] - lbfgs["final_objective"]),
        "max_absolute_score_difference": max(
            abs(a - b) for a, b in zip(scores["gradient_descent"], scores["lbfgs"])
        ),
    }


def seed_metrics(path: Path, result: dict) -> list[dict]:
    predictions: dict[tuple[int, str], list[dict]] = {}
    with path.open(encoding="utf-8", newline="") as stream:
        for record in csv.DictReader(stream):
            predictions.setdefault((int(record["seed"]), record["model"]), []).append(record)
    rows = []
    for (seed, name), records in predictions.items():
        metrics = _metrics(
            [int(row["label"]) for row in records],
            [int(row["prediction"]) for row in records],
            [float(row["score"]) for row in records],
        )
        metrics["f1_synthetic_positive"] = metrics.pop("f1_phishing")
        outer_test_ids = {row["content_sha256"] for row in records}
        if len(outer_test_ids) != len(records) or len(records) != GROUP_COUNT * MESSAGES_PER_GROUP:
            raise AssertionError("Every record must be predicted once per model and seed.")
        models = [row["models"].get(name, {}) for row in result["timings"] if row["seed"] == seed]
        outer_fit = sum(model.get("outer_fit_wall_seconds", 0.0) for model in models)
        inner_fit = sum(
            fold["fit_wall_seconds"]
            for model in models for fold in model.get("inner_threshold_cv", {}).get("folds", [])
        )
        rows.append({
            "seed": seed, "model": name, **metrics, "outer_fit_wall_seconds": outer_fit,
            "inner_fit_wall_seconds": inner_fit,
        })
    return rows


def summarize(values: list[float]) -> dict:
    return {"mean": statistics.mean(values), "sample_sd": statistics.stdev(values),
            "min": min(values), "max": max(values)}


def paired_f1_bootstrap(cv_dir: Path, oof_seed: int = SEEDS[0]) -> dict:
    """Resample whole groups with common draws across models and fixed OOF scores."""
    model_names = ("previous_variant", "variant_fixed_threshold", "variant")
    with (cv_dir / "fold_assignments.csv").open(encoding="utf-8", newline="") as stream:
        group_for_id = {
            row["content_sha256"]: row["group_id_sha256"]
            for row in csv.DictReader(stream) if int(row["seed"]) == oof_seed
        }
    counts: dict[str, dict[str, list[int]]] = defaultdict(
        lambda: {name: [0, 0, 0] for name in model_names}
    )
    with (cv_dir / "predictions.csv").open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            if int(row["seed"]) != oof_seed or row["model"] not in model_names:
                continue
            positive = row["label"] == "1"
            predicted = row["prediction"] == "1"
            counter = counts[group_for_id[row["content_sha256"]]][row["model"]]
            counter[0] += int(positive and predicted)
            counter[1] += int(not positive and predicted)
            counter[2] += int(positive and not predicted)

    groups = [counts[key] for key in sorted(counts)]
    comparisons = (
        ("previous_variant", "variant_fixed_threshold"),
        ("variant_fixed_threshold", "variant"),
        ("previous_variant", "variant"),
    )
    differences: dict[tuple[str, str], list[float]] = {pair: [] for pair in comparisons}

    def model_f1(draw: list[dict[str, list[int]]]) -> dict[str, float]:
        f1_scores = {}
        for name in model_names:
            tp, fp, fn = (sum(group[name][i] for group in draw) for i in range(3))
            denominator = 2 * tp + fp + fn
            f1_scores[name] = 2 * tp / denominator if denominator else 0.0
        return f1_scores

    observed = model_f1(groups)
    rng = random.Random(BOOTSTRAP_SEED)
    for _ in range(BOOTSTRAP_REPLICATES):
        draw = [rng.choice(groups) for _ in range(len(groups))]
        metrics = model_f1(draw)
        for before, after in comparisons:
            differences[before, after].append(metrics[after] - metrics[before])
    return {
        "metric": "f1_synthetic_positive",
        "oof_seed": oof_seed,
        "random_seed": BOOTSTRAP_SEED,
        "replicates": BOOTSTRAP_REPLICATES,
        "groups": len(groups),
        "method": "95% paired group bootstrap percentile interval, inclusive empirical quantiles",
        "scope": "Conditional on this one generated fixture and its fixed out-of-fold predictions; models are not refit.",
        "comparisons": [
            {
                "before": before, "after": after,
                "point_difference": observed[after] - observed[before],
                "ci_95": [
                    statistics.quantiles(differences[before, after], n=40, method="inclusive")[i]
                    for i in (0, 38)
                ],
            }
            for before, after in comparisons
        ],
    }


def write_json(path: Path, payload: object) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New output directory")
    args = parser.parse_args()
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    historical = sorted((Path(__file__).resolve().parents[1] / "results").glob("solver-comparison-run-*.json"))
    config = {
        "seeds": SEEDS,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor(),
        "script_sha256": _file_sha256(Path(__file__)),
        "pipeline_sha256": {
            module.__name__: _file_sha256(Path(module.__file__))
            for module in (evaluation, features, model)
        },
        "historical_artifacts_sha256": {path.name: _file_sha256(path) for path in historical},
        "controlled_solver": {"rows": SOLVER_ROWS, "columns": SOLVER_WIDTH, "shared_l2": L2,
                              "legacy_l2_argument": L2 * SOLVER_ROWS, "gradient_target": GRADIENT_TARGET,
                              "legacy_step": LEGACY_STEP_SIZE, "max_iterations": MAX_ITER},
        "fixture": {
            "kind": "generated metadata via synthetic EML and production parser",
            "source": "local fixture generator; no Enron records or labels",
            "generator_seed": FIXTURE_SEED,
            "groups": GROUP_COUNT,
            "records_per_group": MESSAGES_PER_GROUP,
            "positive_group_probability": 0.22,
            "design_note": (
                "The generator intentionally varies morphology, route and header signals with overlapping "
                "rates by simulated type to exercise both v1 and v2. Metrics describe this scenario only."
            ),
        },
        "paired_bootstrap": {"oof_seed": SEEDS[0], "bootstrap_seed": BOOTSTRAP_SEED,
                             "replicates": BOOTSTRAP_REPLICATES, "resample_unit": "whole group"},
    }
    write_json(output / "experiment_config.json", config)
    features_path, labels_path = make_fixture(output)
    result = evaluate_labeled(features_path, labels_path, output / "synthetic_cv", seeds=SEEDS, n_splits=3, inner_splits=2)
    runs = seed_metrics(output / "synthetic_cv" / "predictions.csv", result)
    flat_rows = []
    for row in runs:
        flat = {key: value for key, value in row.items() if key != "confusion"}
        flat.update(row["confusion"])
        flat_rows.append(flat)
    with (output / "synthetic_cv_by_seed.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(flat_rows[0]))
        writer.writeheader()
        writer.writerows(flat_rows)
    print(f"Saved {output / 'synthetic_cv_by_seed.csv'}", flush=True)
    solver_runs = []
    for pair, seed in enumerate(SEEDS, 1):
        order = ["gradient_descent", "lbfgs"] if pair % 2 else ["lbfgs", "gradient_descent"]
        run = compare_solvers(seed, order)
        write_json(output / f"controlled-solver-run-{pair:02}.json", run)
        solver_runs.append(run)
        print(f"Solver pair {pair} seed={seed}: {run['speed_ratio_gd_over_lbfgs']:.2f}x", flush=True)
    summary = {
        "disclaimer": "The simulation metrics describe generated examples, with no real phishing labels or CDA reproduction.",
        "controlled_solver": {
            "pairs": solver_runs,
            "fit_ratio": summarize([run["speed_ratio_gd_over_lbfgs"] for run in solver_runs]),
            **{
                name: {metric: summarize([run["models"][name][metric] for run in solver_runs])
                       for metric in ("fit_wall_seconds", "predict_wall_seconds", "iterations", "gradient_inf_norm")}
                for name in ("gradient_descent", "lbfgs")
            },
        },
        "synthetic_cv": {
            "rows_by_seed_and_model": runs,
            "models": {
                name: {metric: summarize([row[metric] for row in runs if row["model"] == name]) for metric in (
                    "f1_synthetic_positive", "average_precision", "precision", "recall",
                    "balanced_accuracy", "outer_fit_wall_seconds", "inner_fit_wall_seconds",
                )}
                for name in dict.fromkeys(row["model"] for row in runs)
            },
            "paired_v2_tuned_minus_v1_f1": [
                {
                    "seed": seed,
                    "difference": next(row["f1_synthetic_positive"] for row in runs
                                       if row["seed"] == seed and row["model"] == "variant")
                    - next(row["f1_synthetic_positive"] for row in runs
                           if row["seed"] == seed and row["model"] == "previous_variant"),
                }
                for seed in SEEDS
            ],
            "ablation_status": result["ablation_status"],
            "paired_group_bootstrap": paired_f1_bootstrap(output / "synthetic_cv"),
            "seed_repeat_note": "The generated dataset is reused across CV repeats; these are descriptive paired repeats.",
        },
    }
    write_json(output / "experiment_summary.json", summary)
    print(f"Saved {output / 'experiment_summary.json'}", flush=True)


if __name__ == "__main__":
    main()
