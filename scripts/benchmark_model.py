"""Reproducible same-matrix compute comparison for v1 and v2 logistic solvers."""

from __future__ import annotations

import argparse
import json
import math
import platform
import random
import time
from pathlib import Path

from dt124.model import LegacyLogisticRegression, LogisticRegression


def run(rows_count: int, feature_count: int, seed: int) -> dict:
    if rows_count < 20 or feature_count < 1:
        raise ValueError("Use at least 20 rows and one feature.")
    rng = random.Random(seed)
    rows = [[rng.gauss(0.0, 1.0) for _ in range(feature_count)] for _ in range(rows_count)]
    labels = []
    for row in rows:
        logit = -2.0 + 1.25 * row[0]
        probability = 1.0 / (1.0 + math.exp(-logit))
        labels.append(int(rng.random() < probability))
    if len(set(labels)) != 2:
        raise ValueError("Synthetic benchmark generated one class; increase rows_count or choose another seed.")

    model_results = {}
    fitted_models = (
        ("previous_gradient_descent", LegacyLogisticRegression(l2=0.5, learning_rate=0.2, max_iter=400)),
        ("upgraded_lbfgs", LogisticRegression(l2=0.1, max_iter=200)),
    )
    for name, model in fitted_models:
        fit_start = time.perf_counter()
        model.fit(rows, labels)
        fit_seconds = time.perf_counter() - fit_start
        predict_start = time.perf_counter()
        probabilities = model.predict_proba(rows)
        predict_seconds = time.perf_counter() - predict_start
        model_results[name] = {
            "fit_wall_seconds": fit_seconds,
            "predict_wall_seconds": predict_seconds,
            "fit_rows_per_second": rows_count / fit_seconds if fit_seconds else None,
            "iterations": model.n_iter,
            "converged": model.converged,
            "predictions_created": len(probabilities),
        }

    return {
        "benchmark_kind": "synthetic_same_matrix_compute_comparison_not_phishing_effectiveness",
        "seed": seed,
        "rows": rows_count,
        "features": feature_count,
        "positive_rows": sum(labels),
        "negative_rows": rows_count - sum(labels),
        "models": model_results,
        "comparison_note": "Same synthetic rows/features; objectives differ because v1 reproduces the interim L2 scaling and v2 uses a sample-size-stable penalty.",
        "python_version": platform.python_version(),
        "platform": platform.platform(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=5000)
    parser.add_argument("--features", type=int, default=33)
    parser.add_argument("--seed", type=int, default=17)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    result = run(args.rows, args.features, args.seed)
    rendered = json.dumps(result, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()
