"""Shared metric calculations for offline and API detection reports."""

from __future__ import annotations

from collections.abc import Sequence

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)


def calculate_detection_metrics(
    y_true: Sequence[int],
    probabilities: Sequence[float],
    *,
    threshold: float = 0.5,
    attack_types: Sequence[str] | None = None,
) -> dict:
    """Calculate binary metrics and, when supplied, recall for each attack type."""
    truth = np.asarray(y_true, dtype="int8")
    scores = np.asarray(probabilities, dtype=float)
    predictions = (scores >= threshold).astype("int8")
    result = {
        "accuracy": float(accuracy_score(truth, predictions)),
        "precision": float(precision_score(truth, predictions, zero_division=0)),
        "recall": float(recall_score(truth, predictions, zero_division=0)),
        "f1": float(f1_score(truth, predictions, zero_division=0)),
        "pr_auc_average_precision": float(average_precision_score(truth, scores)),
        "confusion_matrix": confusion_matrix(truth, predictions, labels=[0, 1]).tolist(),
    }
    if attack_types is not None:
        types = np.asarray(attack_types, dtype=object)
        result["recall_by_attack_type"] = {
            str(kind): float(np.mean(predictions[types == kind] == 1))
            for kind in sorted(set(types[truth == 1].tolist()), key=str)
            if np.any((types == kind) & (truth == 1))
        }
    return result
