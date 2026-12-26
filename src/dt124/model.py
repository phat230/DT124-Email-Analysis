"""Deterministic, dependency-free logistic regression and grouped CV helpers."""

from __future__ import annotations

import math
import random
from collections import defaultdict
from typing import Sequence


def _sigmoid(value: float) -> float:
    value = max(-35.0, min(35.0, value))
    return 1.0 / (1.0 + math.exp(-value))


def _dot(left: Sequence[float], right: Sequence[float]) -> float:
    return sum(a * b for a, b in zip(left, right))


class LogisticRegression:
    """L2-regularized, class-weighted logistic regression with L-BFGS updates."""

    def __init__(self, l2: float = 0.1, max_iter: int = 200, tolerance: float = 1e-7, history_size: int = 10):
        if l2 < 0 or max_iter < 1 or tolerance <= 0 or history_size < 1:
            raise ValueError("l2 must be nonnegative; max_iter, tolerance and history_size must be positive.")
        self.l2 = l2
        self.max_iter = max_iter
        self.tolerance = tolerance
        self.history_size = history_size
        self.means: list[float] = []
        self.scales: list[float] = []
        self.weights: list[float] = []
        self.intercept = 0.0
        self.n_iter = 0
        self.converged = False
        self.final_loss: float | None = None

    def _loss_gradient(self, rows: Sequence[Sequence[float]], labels: Sequence[int], sample_weights: Sequence[float],
                       total_weight: float, parameters: Sequence[float]) -> tuple[float, list[float]]:
        loss = 0.0
        gradient = [0.0] * len(parameters)
        for row, label, sample_weight in zip(rows, labels, sample_weights):
            score = parameters[0] + _dot(parameters[1:], row)
            loss += sample_weight * (max(score, 0.0) - label * score + math.log1p(math.exp(-abs(score))))
            residual = sample_weight * (_sigmoid(score) - label) / total_weight
            gradient[0] += residual
            for column, value in enumerate(row, start=1):
                gradient[column] += residual * value
        loss /= total_weight
        loss += 0.5 * self.l2 * _dot(parameters[1:], parameters[1:])
        for column in range(1, len(parameters)):
            gradient[column] += self.l2 * parameters[column]
        return loss, gradient

    def fit(self, rows: Sequence[Sequence[float]], labels: Sequence[int]) -> "LogisticRegression":
        if not rows or len(rows) != len(labels):
            raise ValueError("Training rows and labels must be non-empty and have equal length.")
        if set(labels) != {0, 1}:
            raise ValueError("Training fold must contain both classes 0 and 1.")
        width = len(rows[0])
        if width == 0 or any(len(row) != width for row in rows):
            raise ValueError("Feature vectors must have consistent, non-zero lengths.")
        if any(not math.isfinite(value) for row in rows for value in row):
            raise ValueError("Features must be finite numeric values.")

        count = len(rows)
        self.means = [sum(row[column] for row in rows) / count for column in range(width)]
        self.scales = []
        for column, mean in enumerate(self.means):
            variance = sum((row[column] - mean) ** 2 for row in rows) / count
            self.scales.append(math.sqrt(variance) or 1.0)
        matrix = [[(value - self.means[column]) / self.scales[column] for column, value in enumerate(row)] for row in rows]

        positive = sum(labels)
        negative = count - positive
        sample_weights = [count / (2 * (positive if label else negative)) for label in labels]
        total_weight = sum(sample_weights)
        parameters = [0.0] * (width + 1)  # intercept then standardized coefficients
        loss, gradient = self._loss_gradient(matrix, labels, sample_weights, total_weight, parameters)
        s_history: list[list[float]] = []
        y_history: list[list[float]] = []
        rho_history: list[float] = []
        self.converged = False

        for iteration in range(1, self.max_iter + 1):
            if max(abs(value) for value in gradient) <= self.tolerance:
                self.converged = True
                self.n_iter = iteration - 1
                break

            q = gradient[:]
            alphas = []
            for s_vector, y_vector, rho in zip(reversed(s_history), reversed(y_history), reversed(rho_history)):
                alpha = rho * _dot(s_vector, q)
                alphas.append(alpha)
                q = [value - alpha * y for value, y in zip(q, y_vector)]
            if s_history:
                sy = _dot(s_history[-1], y_history[-1])
                yy = _dot(y_history[-1], y_history[-1])
                scale = sy / yy if yy else 1.0
            else:
                scale = 1.0
            direction = [scale * value for value in q]
            for history_index, (s_vector, y_vector, rho) in enumerate(zip(s_history, y_history, rho_history)):
                beta = rho * _dot(y_vector, direction)
                alpha = alphas[len(alphas) - 1 - history_index]
                direction = [value + s * (alpha - beta) for value, s in zip(direction, s_vector)]
            direction = [-value for value in direction]
            directional_derivative = _dot(gradient, direction)
            if directional_derivative >= 0:
                s_history.clear()
                y_history.clear()
                rho_history.clear()
                direction = [-value for value in gradient]
                directional_derivative = -_dot(gradient, gradient)

            step_size = 1.0
            accepted = False
            while step_size >= 1e-10:
                candidate = [value + step_size * delta for value, delta in zip(parameters, direction)]
                candidate_loss, candidate_gradient = self._loss_gradient(
                    matrix, labels, sample_weights, total_weight, candidate
                )
                if candidate_loss <= loss + 1e-4 * step_size * directional_derivative:
                    accepted = True
                    break
                step_size *= 0.5
            self.n_iter = iteration
            if not accepted:
                self.converged = max(abs(value) for value in gradient) <= 1e-5
                break

            s_vector = [new - old for old, new in zip(parameters, candidate)]
            y_vector = [new - old for old, new in zip(gradient, candidate_gradient)]
            curvature = _dot(s_vector, y_vector)
            if curvature > 1e-12:
                if len(s_history) == self.history_size:
                    s_history.pop(0)
                    y_history.pop(0)
                    rho_history.pop(0)
                s_history.append(s_vector)
                y_history.append(y_vector)
                rho_history.append(1.0 / curvature)
            parameters, loss, gradient = candidate, candidate_loss, candidate_gradient
            if max(abs(value) for value in gradient) <= self.tolerance:
                self.converged = True
                break

        self.intercept, self.weights = parameters[0], parameters[1:]
        self.final_loss = loss
        return self

    def predict_proba(self, rows: Sequence[Sequence[float]]) -> list[float]:
        if not self.weights:
            raise ValueError("Model has not been fitted.")
        probabilities = []
        for row in rows:
            if len(row) != len(self.weights):
                raise ValueError("Prediction features have a different width from training features.")
            scaled = [(value - self.means[column]) / self.scales[column] for column, value in enumerate(row)]
            probabilities.append(_sigmoid(self.intercept + _dot(self.weights, scaled)))
        return probabilities

    def predict(self, rows: Sequence[Sequence[float]], threshold: float = 0.5) -> list[int]:
        if not 0 <= threshold <= 1:
            raise ValueError("threshold must be between 0 and 1.")
        return [int(probability >= threshold) for probability in self.predict_proba(rows)]


class LegacyLogisticRegression:
    """Faithful interim-report model retained for paired v1/v2 comparison."""

    def __init__(self, l2: float = 0.5, learning_rate: float = 0.2, max_iter: int = 400):
        self.l2 = l2
        self.learning_rate = learning_rate
        self.max_iter = max_iter
        self.means: list[float] = []
        self.scales: list[float] = []
        self.weights: list[float] = []
        self.intercept = 0.0
        self.n_iter = 0
        self.converged = False

    def fit(self, rows: Sequence[Sequence[float]], labels: Sequence[int]) -> "LegacyLogisticRegression":
        if not rows or len(rows) != len(labels) or set(labels) != {0, 1}:
            raise ValueError("Legacy training requires aligned non-empty rows and both classes.")
        width = len(rows[0])
        if width == 0 or any(len(row) != width for row in rows):
            raise ValueError("Feature vectors must have consistent, non-zero lengths.")
        count = len(rows)
        self.means = [sum(row[column] for row in rows) / count for column in range(width)]
        self.scales = []
        for column, mean in enumerate(self.means):
            variance = sum((row[column] - mean) ** 2 for row in rows) / count
            self.scales.append(math.sqrt(variance) or 1.0)
        matrix = [[(value - self.means[column]) / self.scales[column] for column, value in enumerate(row)] for row in rows]
        positive = sum(labels)
        negative = count - positive
        class_weights = [count / (2 * (negative if label == 0 else positive)) for label in labels]
        self.weights = [0.0] * width
        self.intercept = 0.0
        self.converged = False
        for iteration in range(1, self.max_iter + 1):
            gradient = [self.l2 * weight / count for weight in self.weights]
            intercept_gradient = 0.0
            for row, label, class_weight in zip(matrix, labels, class_weights):
                probability = _sigmoid(self.intercept + _dot(self.weights, row))
                error = (probability - label) * class_weight / count
                intercept_gradient += error
                for column, value in enumerate(row):
                    gradient[column] += error * value
            largest_change = abs(self.learning_rate * intercept_gradient)
            self.intercept -= self.learning_rate * intercept_gradient
            for column, value in enumerate(gradient):
                change = self.learning_rate * value
                self.weights[column] -= change
                largest_change = max(largest_change, abs(change))
            self.n_iter = iteration
            if largest_change < 1e-7:
                self.converged = True
                break
        return self

    def predict_proba(self, rows: Sequence[Sequence[float]]) -> list[float]:
        if not self.weights:
            raise ValueError("Model has not been fitted.")
        probabilities = []
        for row in rows:
            if len(row) != len(self.weights):
                raise ValueError("Prediction features have a different width from training features.")
            scaled = [(value - self.means[column]) / self.scales[column] for column, value in enumerate(row)]
            probabilities.append(_sigmoid(self.intercept + _dot(self.weights, scaled)))
        return probabilities


def grouped_stratified_folds(
    labels: Sequence[int], groups: Sequence[str], n_splits: int, seed: int
) -> list[list[int]]:
    """Assign whole groups to folds while balancing class counts; fail closed if impossible."""
    if len(labels) != len(groups) or n_splits < 2:
        raise ValueError("Labels/groups must align and n_splits must be at least 2.")
    if set(labels) != {0, 1}:
        raise ValueError("Grouped stratification requires both binary classes.")
    group_rows: dict[str, list[int]] = defaultdict(list)
    for index, group in enumerate(groups):
        group_rows[group].append(index)
    group_counts = {}
    for group, indexes in group_rows.items():
        positive = sum(labels[index] for index in indexes)
        group_counts[group] = (len(indexes) - positive, positive, len(indexes))
    positive_groups = sum(positive > 0 for _, positive, _ in group_counts.values())
    negative_groups = sum(negative > 0 for negative, _, _ in group_counts.values())
    if positive_groups < n_splits or negative_groups < n_splits:
        raise ValueError(
            f"Group-aware {n_splits}-fold CV requires at least {n_splits} distinct groups "
            f"containing each class; found positive={positive_groups}, negative={negative_groups}."
        )

    rng = random.Random(seed)
    group_names = list(group_rows)
    total_positive = sum(labels)
    total_negative = len(labels) - total_positive
    weights = (1 / (total_negative + 1), 1 / (total_positive + 1), 0.15 / (len(labels) + 1))
    targets = (total_negative / n_splits, total_positive / n_splits, len(labels) / n_splits)
    best: list[list[int]] | None = None
    best_score = float("inf")
    for _ in range(200):
        rng.shuffle(group_names)
        ordered = sorted(group_names, key=lambda name: len(group_rows[name]), reverse=True)
        # Seed each fold with both classes, using a mixed group where possible.
        mixed = [group for group in ordered if group_counts[group][0] and group_counts[group][1]]
        seeded = {group: fold for fold, group in enumerate(mixed[:n_splits])}
        remaining = n_splits - len(seeded)
        if remaining:
            negative_only = [group for group in ordered if group_counts[group][1] == 0]
            positive_only = [group for group in ordered if group_counts[group][0] == 0]
            first_fold = len(seeded)
            for fold, (negative, positive) in enumerate(
                zip(negative_only[:remaining], positive_only[:remaining]), start=first_fold
            ):
                seeded[negative] = fold
                seeded[positive] = fold
        folds: list[list[int]] = [[] for _ in range(n_splits)]
        counts = [[0, 0, 0] for _ in range(n_splits)]  # negative, positive, total
        for group in sorted(ordered, key=lambda name: name not in seeded):
            incoming = group_counts[group]
            fold_id = seeded.get(group)
            if fold_id is None:
                # Minimize the increase in total weighted squared imbalance.
                # Terms independent of the destination fold cancel out.
                fold_id = min(
                    range(n_splits),
                    key=lambda fold: (
                        sum(current * added * weight
                            for current, added, weight in zip(counts[fold], incoming, weights)),
                        counts[fold][2],
                        fold,
                    ),
                )
            folds[fold_id].extend(group_rows[group])
            for column, amount in enumerate(incoming):
                counts[fold_id][column] += amount

        score = sum(
            (count - target) ** 2 * weight
            for row in counts for count, target, weight in zip(row, targets, weights)
        )
        if score < best_score:
            best = folds
            best_score = score
            if score == 0.0:
                break
    if best is None:
        raise ValueError("Could not form group-aware folds with both classes in every fold.")
    return best
