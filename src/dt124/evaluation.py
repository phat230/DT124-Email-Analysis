"""Nested, group-aware evaluation on an explicitly labeled subset."""

from __future__ import annotations

import csv
import hashlib
import json
import math
import platform
import statistics
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .features import FEATURE_NAMES, LEGACY_FEATURE_NAMES, baseline_prediction, feature_vector, feature_vector_v1
from .model import LegacyLogisticRegression, LogisticRegression, grouped_stratified_folds

DEFAULT_SEEDS = (17, 41, 73)
DEFAULT_INNER_FOLDS = 2
ABLATION_FEATURES = {
    "without_urls": {name for name in FEATURE_NAMES if name.startswith("url_")},
    "without_authentication": {
        "spf_claim_fail_count_log1p", "dkim_claim_fail_count_log1p", "dmarc_claim_fail_count_log1p",
        "auth_header_present", "auth_claim_syntax_invalid", "dkim_signature_invalid_count_log1p",
    },
    "without_attachment_metadata": {
        "attachment_present", "attachment_count_log1p", "risky_attachment_count_log1p",
        "double_extension_count_log1p",
    },
}
MODEL_NAMES = ("baseline", "previous_variant", "variant_fixed_threshold", "variant", *ABLATION_FEATURES)


def _iter_jsonl(path: Path):
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_number} in {path}.") from exc


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_labels(path: Path) -> dict[str, int]:
    labels: dict[str, int] = {}
    with path.open(newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream)
        required = {"content_sha256", "label"}
        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise ValueError("Label CSV must contain columns content_sha256,label.")
        for row_number, row in enumerate(reader, start=2):
            key = (row.get("content_sha256") or "").strip().casefold()
            raw_label = (row.get("label") or "").strip()
            if len(key) != 64 or any(char not in "0123456789abcdef" for char in key):
                raise ValueError(f"Invalid SHA-256 id on label CSV row {row_number}.")
            if raw_label not in {"0", "1"}:
                raise ValueError(f"Label on row {row_number} must be 0 (benign) or 1 (phishing).")
            if key in labels:
                raise ValueError(f"Duplicate label for content_sha256 on row {row_number}.")
            labels[key] = int(raw_label)
    return labels


def _metrics(labels: list[int], predictions: list[int], scores: list[float]) -> dict:
    tp = sum(y == 1 and p == 1 for y, p in zip(labels, predictions))
    tn = sum(y == 0 and p == 0 for y, p in zip(labels, predictions))
    fp = sum(y == 0 and p == 1 for y, p in zip(labels, predictions))
    fn = sum(y == 1 and p == 0 for y, p in zip(labels, predictions))
    positive_support = sum(labels)
    negative_support = len(labels) - positive_support
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / positive_support if positive_support else 0.0
    specificity = tn / negative_support if negative_support else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    # Average precision uses whole tied-score groups, avoiding arbitrary ordering within ties.
    ranked = sorted(zip(scores, labels), reverse=True)
    average_precision = 0.0
    true_positives = seen = 0
    cursor = 0
    while cursor < len(ranked):
        stop = cursor + 1
        while stop < len(ranked) and ranked[stop][0] == ranked[cursor][0]:
            stop += 1
        block_positive = sum(label for _, label in ranked[cursor:stop])
        seen += stop - cursor
        true_positives += block_positive
        if positive_support:
            average_precision += (block_positive / positive_support) * (true_positives / seen)
        cursor = stop

    # Mann-Whitney rank statistic with average ranks for tied scores.
    ascending = sorted(zip(scores, labels))
    negative_ranks = 0.0
    negative_before = 0
    cursor = 0
    while cursor < len(ascending):
        stop = cursor + 1
        while stop < len(ascending) and ascending[stop][0] == ascending[cursor][0]:
            stop += 1
        block_positive = sum(label for _, label in ascending[cursor:stop])
        block_negative = stop - cursor - block_positive
        negative_ranks += block_positive * (negative_before + block_negative / 2)
        negative_before += block_negative
        cursor = stop
    roc_auc = (
        negative_ranks / (positive_support * negative_support)
        if positive_support and negative_support else None
    )
    brier = sum((score - label) ** 2 for score, label in zip(scores, labels)) / len(labels) if labels else None
    return {
        "support": len(labels), "positive_support": positive_support, "negative_support": negative_support,
        "precision": precision, "recall": recall, "specificity": specificity, "f1_phishing": f1,
        "balanced_accuracy": (recall + specificity) / 2,
        "average_precision": average_precision if positive_support else None,
        "roc_auc": roc_auc,
        "brier_score": brier,
        "confusion": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
    }


def _select_f1_threshold(labels: list[int], probabilities: list[float]) -> tuple[float, float]:
    """Select a threshold from inner OOF probabilities only; never inspect the outer fold."""
    ranked = sorted(zip(probabilities, labels), reverse=True)
    candidates = sorted({0.5, *probabilities}, reverse=True)
    best: tuple[float, float, float, float] | None = None
    true_positive = false_positive = cursor = 0
    total_positive = sum(labels)
    total_negative = len(labels) - total_positive
    for threshold in candidates:
        while cursor < len(ranked) and ranked[cursor][0] >= threshold:
            stop = cursor + 1
            while stop < len(ranked) and ranked[stop][0] == ranked[cursor][0]:
                stop += 1
            block_positive = sum(label for _, label in ranked[cursor:stop])
            true_positive += block_positive
            false_positive += stop - cursor - block_positive
            cursor = stop
        true_negative = total_negative - false_positive
        precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 0.0
        recall = true_positive / total_positive if total_positive else 0.0
        specificity = true_negative / total_negative if total_negative else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        candidate = (f1, (recall + specificity) / 2, -abs(threshold - 0.5), threshold)
        if best is None or candidate > best:
            best = candidate
    assert best is not None
    return best[3], best[0]


def _select_features(row: list[float], indexes: list[int]) -> list[float]:
    return [row[index] for index in indexes]


def _inner_threshold(
    matrix: list[list[float]], labels: list[int], groups: list[str], seed: int,
    feature_indexes: list[int], n_splits: int = DEFAULT_INNER_FOLDS,
) -> tuple[float, float, dict]:
    folds = grouped_stratified_folds(labels, groups, n_splits=n_splits, seed=seed)
    oof_probabilities = [0.0] * len(labels)
    diagnostics = []
    assignments = []
    for fold_index, validation_indexes in enumerate(folds):
        validation_set = set(validation_indexes)
        train_indexes = [index for index in range(len(labels)) if index not in validation_set]
        if set(groups[index] for index in train_indexes) & set(groups[index] for index in validation_indexes):
            raise AssertionError("Group leakage detected between inner train and validation partitions.")
        if len({labels[index] for index in train_indexes}) != 2:
            raise ValueError(f"Inner fold {fold_index + 1} training partition lacks a class.")
        model = LogisticRegression(l2=0.1, max_iter=200)
        started = time.perf_counter()
        model.fit([_select_features(matrix[i], feature_indexes) for i in train_indexes], [labels[i] for i in train_indexes])
        fit_seconds = time.perf_counter() - started
        probabilities = model.predict_proba([_select_features(matrix[i], feature_indexes) for i in validation_indexes])
        for index, probability in zip(validation_indexes, probabilities):
            oof_probabilities[index] = probability
            assignments.append({"local_index": index, "inner_fold": fold_index + 1})
        diagnostics.append({"fold": fold_index + 1, "fit_wall_seconds": fit_seconds, "iterations": model.n_iter,
                            "converged": model.converged, "final_loss": model.final_loss,
                            "train_messages": len(train_indexes), "validation_messages": len(validation_indexes),
                            "train_groups": len({groups[index] for index in train_indexes}),
                            "validation_groups": len({groups[index] for index in validation_indexes})})
    threshold, inner_f1 = _select_f1_threshold(labels, oof_probabilities)
    return threshold, inner_f1, {"folds": diagnostics, "assignments": assignments, "threshold_oof_f1": inner_f1}


def _aggregate(rows: list[dict]) -> dict:
    keys = ("precision", "recall", "specificity", "f1_phishing", "balanced_accuracy", "average_precision", "roc_auc", "brier_score")
    output = {}
    for key in keys:
        values = [row[key] for row in rows if row.get(key) is not None]
        output[key] = {
            "mean": statistics.mean(values) if values else None,
            "sample_stddev": statistics.stdev(values) if len(values) > 1 else (0.0 if values else None),
            "min": min(values) if values else None,
            "max": max(values) if values else None,
            "fold_count": len(values),
        }
    thresholds = [row["threshold"] for row in rows if "threshold" in row]
    if thresholds:
        output["threshold"] = {"mean": statistics.mean(thresholds), "min": min(thresholds), "max": max(thresholds)}
    return output


def _paired_differences(fold_rows: dict[str, list[dict]]) -> dict:
    comparisons = {
        "v2_fixed_minus_previous": ("previous_variant", "variant_fixed_threshold"),
        "v2_tuned_minus_v2_fixed": ("variant_fixed_threshold", "variant"),
        "v2_tuned_minus_previous": ("previous_variant", "variant"),
    }
    metrics = ("f1_phishing", "average_precision", "balanced_accuracy", "roc_auc", "brier_score")
    result = {}
    for comparison, (lower_name, upper_name) in comparisons.items():
        lower = {(row["seed"], row["fold"]): row for row in fold_rows[lower_name]}
        upper = {(row["seed"], row["fold"]): row for row in fold_rows[upper_name]}
        paired = {}
        for metric in metrics:
            differences = [
                upper[key][metric] - lower[key][metric]
                for key in sorted(set(lower) & set(upper))
                if upper[key].get(metric) is not None and lower[key].get(metric) is not None
            ]
            paired[metric] = {
                "mean_difference": statistics.mean(differences) if differences else None,
                "sample_stddev": statistics.stdev(differences) if len(differences) > 1 else (0.0 if differences else None),
                "min_difference": min(differences) if differences else None,
                "max_difference": max(differences) if differences else None,
                "paired_fold_count": len(differences),
            }
        result[comparison] = {"lower_model": lower_name, "upper_model": upper_name, "upper_minus_lower": paired}
    return result


def evaluate_labeled(
    features_path: Path,
    labels_path: Path,
    output_dir: Path,
    seeds: tuple[int, ...] = DEFAULT_SEEDS,
    n_splits: int = 3,
    inner_splits: int = DEFAULT_INNER_FOLDS,
) -> dict:
    """Evaluate a fixed baseline and tuned metadata models with nested grouped CV."""
    if len(set(seeds)) != len(seeds):
        raise ValueError("Seeds must be unique.")
    if not seeds or n_splits < 2 or inner_splits < 2:
        raise ValueError("Provide at least one seed and at least two outer and inner folds.")
    labels_by_hash = _load_labels(labels_path)
    records_by_hash = {}
    for record in _iter_jsonl(features_path):
        key = record.get("content_sha256")
        if key in labels_by_hash:
            records_by_hash[key] = record
    unknown_ids = sorted(set(labels_by_hash) - set(records_by_hash))
    if unknown_ids:
        raise ValueError(f"{len(unknown_ids)} label id(s) do not match deduplicated feature records.")
    records = [records_by_hash[key] for key in sorted(labels_by_hash)]
    labels = [labels_by_hash[record["content_sha256"]] for record in records]
    groups = [record.get("thread_group_id") or record["content_sha256"] for record in records]
    if set(labels) != {0, 1}:
        raise ValueError("Labeled subset must contain both benign (0) and phishing (1) examples.")

    matrix = [feature_vector(record) for record in records]
    legacy_matrix = [feature_vector_v1(record) for record in records]
    name_to_index = {name: index for index, name in enumerate(FEATURE_NAMES)}
    full_indexes = list(range(len(FEATURE_NAMES)))
    ablation_indexes = {
        name: [index for index, feature in enumerate(FEATURE_NAMES) if feature not in omitted]
        for name, omitted in ABLATION_FEATURES.items()
    }
    ablation_status = {}
    for name, omitted in ABLATION_FEATURES.items():
        removed_indexes = [name_to_index[feature] for feature in omitted]
        has_variation = any(len({row[index] for row in matrix}) > 1 for index in removed_indexes)
        ablation_status[name] = "evaluated" if has_variation else "not_informative_all_removed_features_constant"

    output_dir.mkdir(parents=True, exist_ok=True)
    config = {
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "features_file": str(features_path), "features_sha256": _file_sha256(features_path),
        "labels_file": str(labels_path), "labels_sha256": _file_sha256(labels_path),
        "labeled_messages": len(records), "positive_messages": sum(labels),
        "negative_messages": len(labels) - sum(labels), "unique_groups": len(set(groups)),
        "outer_folds": n_splits, "inner_folds": inner_splits, "seeds": list(seeds),
        "feature_schema_version": "metadata_model_features_v2",
        "inner_seed_rule": "outer_seed*1000 + outer_fold*10; shared across v2 and all informative ablations",
        "split_unit": "thread_group_id; entire groups stay in one fold at both levels",
        "outer_repeats_are_not_independent": True,
        "deduplication": "preparation removed exact-content and normalized Message-ID duplicates",
        "baseline": "fixed positive if any documented safe-indicator rule fires",
        "previous_variant": "faithful interim-report model: 15 raw-count features, fixed 0.5 threshold, batch gradient descent",
        "previous_variant_config": {"l2": 0.5, "learning_rate": 0.2, "max_iter": 400,
                                     "threshold": 0.5, "regularization_gradient_scales_by_sample_count": True},
        "variant_fixed_threshold": "upgraded 33-feature L2 logistic model with fixed 0.5 threshold",
        "variant": "upgraded 33-feature class-weighted L2 logistic regression with L-BFGS/backtracking optimizer",
        "threshold_policy": "variant and ablations choose threshold maximizing inner group-OOF phishing F1; ties prefer balanced accuracy then threshold nearest 0.5; variant_fixed_threshold and previous_variant use 0.5",
        "model_l2": 0.1, "model_max_iter": 200, "optimizer": "L-BFGS with Armijo backtracking",
        "class_weighting": "balanced inverse-frequency weights estimated from each training partition only",
        "feature_names": list(FEATURE_NAMES), "previous_variant_feature_names": list(LEGACY_FEATURE_NAMES),
        "ablations": {name: {"status": ablation_status[name], "removed_features": sorted(features)}
                      for name, features in ABLATION_FEATURES.items()},
        "metrics": ["precision", "recall", "f1_phishing", "specificity", "balanced_accuracy",
                    "average_precision", "roc_auc", "brier_score", "confusion"],
        "python_version": platform.python_version(), "platform": platform.platform(),
    }
    (output_dir / "config.json").write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")

    active_models = ["previous_variant", "variant_fixed_threshold", "variant",
                     *(name for name in ABLATION_FEATURES if ablation_status[name] == "evaluated")]
    fold_rows: dict[str, list[dict]] = {name: [] for name in MODEL_NAMES}
    predictions: dict[str, dict[str, list[tuple[int, float]]]] = {
        name: defaultdict(list) for name in MODEL_NAMES
    }
    timings = []
    assignment_rows = []
    inner_assignment_rows = []
    prediction_rows = []
    coefficient_rows = []
    log_lines = [f"messages={len(records)} outer_folds={n_splits} inner_folds={inner_splits} seeds={list(seeds)}"]

    for seed in seeds:
        outer_folds = grouped_stratified_folds(labels, groups, n_splits=n_splits, seed=seed)
        for fold_index, test_indexes in enumerate(outer_folds):
            test_set = set(test_indexes)
            train_indexes = [index for index in range(len(records)) if index not in test_set]
            if set(groups[i] for i in train_indexes) & set(groups[i] for i in test_indexes):
                raise AssertionError("Group leakage detected between outer train and test partitions.")
            if set(labels[i] for i in train_indexes) != {0, 1}:
                raise ValueError(f"Seed {seed}, outer fold {fold_index + 1} training partition lacks a class.")
            train_matrix = [matrix[i] for i in train_indexes]
            train_labels = [labels[i] for i in train_indexes]
            train_groups = [groups[i] for i in train_indexes]
            y_test = [labels[i] for i in test_indexes]

            for index in test_indexes:
                assignment_rows.append({"seed": seed, "fold": fold_index + 1,
                                        "content_sha256": records[index]["content_sha256"],
                                        "group_id_sha256": groups[index], "label": labels[index]})

            baseline_start = time.perf_counter()
            baseline_scores = [float(baseline_prediction(records[i])) for i in test_indexes]
            baseline_seconds = time.perf_counter() - baseline_start
            baseline_predictions = [int(score >= 0.5) for score in baseline_scores]
            baseline_metrics = _metrics(y_test, baseline_predictions, baseline_scores)
            baseline_metrics.update({"seed": seed, "fold": fold_index + 1, "threshold": 0.5})
            fold_rows["baseline"].append(baseline_metrics)
            log_lines.append(
                f"seed={seed} fold={fold_index + 1} model=baseline f1={baseline_metrics['f1_phishing']:.4f} "
                f"ap={baseline_metrics['average_precision']:.4f}"
            )
            for index, score, prediction in zip(test_indexes, baseline_scores, baseline_predictions):
                predictions["baseline"][records[index]["content_sha256"]].append((prediction, score))
                prediction_rows.append({"seed": seed, "fold": fold_index + 1, "model": "baseline",
                                        "content_sha256": records[index]["content_sha256"], "label": labels[index],
                                        "threshold": 0.5, "score": score, "prediction": prediction})

            legacy_model = LegacyLogisticRegression(l2=0.5, learning_rate=0.2, max_iter=400)
            legacy_fit_start = time.perf_counter()
            legacy_model.fit([legacy_matrix[i] for i in train_indexes], train_labels)
            legacy_fit_seconds = time.perf_counter() - legacy_fit_start
            legacy_predict_start = time.perf_counter()
            legacy_scores = legacy_model.predict_proba([legacy_matrix[i] for i in test_indexes])
            legacy_predict_seconds = time.perf_counter() - legacy_predict_start
            legacy_predictions = [int(score >= 0.5) for score in legacy_scores]
            legacy_metrics = _metrics(y_test, legacy_predictions, legacy_scores)
            legacy_metrics.update({"seed": seed, "fold": fold_index + 1, "threshold": 0.5,
                                   "optimizer_iterations": legacy_model.n_iter,
                                   "optimizer_converged": legacy_model.converged})
            fold_rows["previous_variant"].append(legacy_metrics)
            coefficient_rows.append({"seed": seed, "fold": fold_index + 1, "model": "previous_variant",
                                     "feature_name": "(intercept)", "standardized_coefficient": legacy_model.intercept})
            coefficient_rows.extend(
                {"seed": seed, "fold": fold_index + 1, "model": "previous_variant",
                 "feature_name": LEGACY_FEATURE_NAMES[index], "standardized_coefficient": coefficient}
                for index, coefficient in enumerate(legacy_model.weights)
            )
            for index, score, prediction in zip(test_indexes, legacy_scores, legacy_predictions):
                key = records[index]["content_sha256"]
                predictions["previous_variant"][key].append((prediction, score))
                prediction_rows.append({"seed": seed, "fold": fold_index + 1, "model": "previous_variant",
                                        "content_sha256": key, "label": labels[index],
                                        "threshold": 0.5, "score": score, "prediction": prediction})
            log_lines.append(
                f"seed={seed} fold={fold_index + 1} model=previous_variant f1={legacy_metrics['f1_phishing']:.4f} "
                f"ap={legacy_metrics['average_precision']:.4f} threshold=0.5000 "
                f"iter={legacy_model.n_iter} converged={legacy_model.converged} fit_s={legacy_fit_seconds:.6f}"
            )

            model_timing = {"seed": seed, "fold": fold_index + 1, "train_messages": len(train_indexes),
                            "test_messages": len(test_indexes), "baseline_predict_wall_seconds": baseline_seconds,
                            "models": {"previous_variant": {
                                "outer_fit_wall_seconds": legacy_fit_seconds,
                                "outer_predict_wall_seconds": legacy_predict_seconds,
                                "optimizer_iterations": legacy_model.n_iter,
                                "optimizer_converged": legacy_model.converged,
                            }}}
            for model_name in active_models:
                if model_name == "previous_variant":
                    continue
                if model_name == "variant_fixed_threshold":
                    indexes = full_indexes
                    threshold, inner_f1, inner_timing = 0.5, None, {"folds": [], "threshold_oof_f1": None}
                else:
                    indexes = full_indexes if model_name == "variant" else ablation_indexes[model_name]
                    threshold_seed = seed * 1000 + (fold_index + 1) * 10
                    threshold, inner_f1, inner_timing = _inner_threshold(
                        train_matrix, train_labels, train_groups, threshold_seed, indexes, inner_splits
                    )
                    if model_name == "variant":
                        for assignment in inner_timing["assignments"]:
                            global_index = train_indexes[assignment["local_index"]]
                            inner_assignment_rows.append({
                                "seed": seed, "outer_fold": fold_index + 1,
                                "inner_fold": assignment["inner_fold"],
                                "content_sha256": records[global_index]["content_sha256"],
                                "group_id_sha256": groups[global_index], "label": labels[global_index],
                            })
                model = LogisticRegression(l2=0.1, max_iter=200)
                fit_start = time.perf_counter()
                model.fit([_select_features(train_matrix[i], indexes) for i in range(len(train_indexes))], train_labels)
                fit_seconds = time.perf_counter() - fit_start
                predict_start = time.perf_counter()
                test_probabilities = model.predict_proba([_select_features(matrix[i], indexes) for i in test_indexes])
                predict_seconds = time.perf_counter() - predict_start
                test_predictions = [int(probability >= threshold) for probability in test_probabilities]
                metrics = _metrics(y_test, test_predictions, test_probabilities)
                metrics.update({"seed": seed, "fold": fold_index + 1, "threshold": threshold,
                                "inner_threshold_selection_f1": inner_f1,
                                "optimizer_iterations": model.n_iter, "optimizer_converged": model.converged,
                                "training_loss": model.final_loss})
                fold_rows[model_name].append(metrics)
                coefficient_rows.append({"seed": seed, "fold": fold_index + 1, "model": model_name,
                                         "feature_name": "(intercept)", "standardized_coefficient": model.intercept})
                coefficient_rows.extend(
                    {"seed": seed, "fold": fold_index + 1, "model": model_name,
                     "feature_name": FEATURE_NAMES[index], "standardized_coefficient": coefficient}
                    for index, coefficient in zip(indexes, model.weights)
                )
                for index, score, prediction in zip(test_indexes, test_probabilities, test_predictions):
                    key = records[index]["content_sha256"]
                    predictions[model_name][key].append((prediction, score))
                    prediction_rows.append({"seed": seed, "fold": fold_index + 1, "model": model_name,
                                            "content_sha256": key, "label": labels[index],
                                            "threshold": threshold, "score": score, "prediction": prediction})
                model_timing["models"][model_name] = {
                    "outer_fit_wall_seconds": fit_seconds, "outer_predict_wall_seconds": predict_seconds,
                    "inner_threshold_cv": inner_timing, "optimizer_iterations": model.n_iter,
                    "optimizer_converged": model.converged,
                }
                log_lines.append(
                    f"seed={seed} fold={fold_index + 1} model={model_name} f1={metrics['f1_phishing']:.4f} "
                    f"ap={metrics['average_precision']:.4f} threshold={threshold:.4f} "
                    f"iter={model.n_iter} converged={model.converged} fit_s={fit_seconds:.6f}"
                )
            timings.append(model_timing)

    for name in ABLATION_FEATURES:
        if ablation_status[name] != "evaluated":
            log_lines.append(f"ablation={name} status={ablation_status[name]}")

    summaries = {}
    for name, rows in fold_rows.items():
        summaries[name] = _aggregate(rows) if rows else {"status": ablation_status.get(name, "not_evaluated"), "fold_count": 0}
    outer_fit_seconds = {
        name: sum(row["models"].get(name, {}).get("outer_fit_wall_seconds", 0.0) for row in timings)
        for name in active_models
    }
    outer_predict_seconds = {
        name: sum(row["models"].get(name, {}).get("outer_predict_wall_seconds", 0.0) for row in timings)
        for name in active_models
    }
    inner_fit_seconds = {
        name: sum(
            sum(fold["fit_wall_seconds"] for fold in row["models"].get(name, {}).get("inner_threshold_cv", {}).get("folds", []))
            for row in timings
        )
        for name in active_models
    }
    result = {
        "protocol": "nested repeated group-stratified cross-validation",
        "folds": fold_rows,
        "summary": summaries,
        "paired_differences": _paired_differences(fold_rows),
        "ablation_status": ablation_status,
        "stability_note": "Sample SD across repeated seed-fold scores is descriptive; repeated test partitions overlap and are not independent.",
        "probability_note": "The class-weighted model scores are used for ranking and thresholding; they are not asserted to be calibrated probabilities.",
        "timings": timings,
        "cost": {
            "labeled_feature_rows": len(records),
            "outer_model_fit_wall_seconds": outer_fit_seconds,
            "outer_model_predict_wall_seconds": outer_predict_seconds,
            "inner_threshold_fit_wall_seconds": inner_fit_seconds,
            "total_model_fit_wall_seconds": sum(outer_fit_seconds.values()) + sum(inner_fit_seconds.values()),
            "baseline_predict_wall_seconds": sum(row["baseline_predict_wall_seconds"] for row in timings),
            "resource_scope": "wall-clock model evaluation; excludes download, parsing, annotation, and report writing",
        },
    }
    (output_dir / "metrics.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    with (output_dir / "fold_assignments.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=["seed", "fold", "content_sha256", "group_id_sha256", "label"])
        writer.writeheader()
        writer.writerows(assignment_rows)
    with (output_dir / "inner_fold_assignments.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=["seed", "outer_fold", "inner_fold", "content_sha256", "group_id_sha256", "label"])
        writer.writeheader()
        writer.writerows(inner_assignment_rows)
    with (output_dir / "predictions.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=["seed", "fold", "model", "content_sha256", "label", "threshold", "score", "prediction"])
        writer.writeheader()
        writer.writerows(prediction_rows)
    with (output_dir / "coefficients.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=["seed", "fold", "model", "feature_name", "standardized_coefficient"])
        writer.writeheader()
        writer.writerows(coefficient_rows)

    error_path = output_dir / "error_analysis.csv"
    with error_path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=[
            "content_sha256", "thread_group_id_sha256", "label", "baseline_majority_prediction",
            "previous_variant_majority_prediction", "previous_variant_mean_score", "previous_variant_error",
            "variant_fixed_threshold_majority_prediction", "variant_fixed_threshold_mean_score", "variant_fixed_threshold_error",
            "variant_majority_prediction", "variant_mean_score", "baseline_error", "variant_error", "safe_indicators",
        ])
        writer.writeheader()
        for record, label in zip(records, labels):
            key = record["content_sha256"]
            baseline_votes = predictions["baseline"][key]
            previous_votes = predictions["previous_variant"][key]
            fixed_votes = predictions["variant_fixed_threshold"][key]
            variant_votes = predictions["variant"][key]
            baseline_vote = int(sum(prediction for prediction, _ in baseline_votes) * 2 >= len(baseline_votes))
            previous_vote = int(sum(prediction for prediction, _ in previous_votes) * 2 >= len(previous_votes))
            fixed_vote = int(sum(prediction for prediction, _ in fixed_votes) * 2 >= len(fixed_votes))
            variant_vote = int(sum(prediction for prediction, _ in variant_votes) * 2 >= len(variant_votes))
            previous_mean_score = statistics.mean(score for _, score in previous_votes)
            fixed_mean_score = statistics.mean(score for _, score in fixed_votes)
            variant_mean_score = statistics.mean(score for _, score in variant_votes)
            writer.writerow({
                "content_sha256": key, "thread_group_id_sha256": record.get("thread_group_id", ""),
                "label": label, "baseline_majority_prediction": baseline_vote,
                "previous_variant_majority_prediction": previous_vote,
                "previous_variant_mean_score": previous_mean_score,
                "previous_variant_error": int(previous_vote != label),
                "variant_fixed_threshold_majority_prediction": fixed_vote,
                "variant_fixed_threshold_mean_score": fixed_mean_score,
                "variant_fixed_threshold_error": int(fixed_vote != label),
                "variant_majority_prediction": variant_vote, "variant_mean_score": variant_mean_score,
                "baseline_error": int(baseline_vote != label), "variant_error": int(variant_vote != label),
                "safe_indicators": ";".join(record.get("safe_indicators", [])),
            })
    (output_dir / "run.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    return result
