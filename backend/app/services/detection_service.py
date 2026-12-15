"""Application service that runs the shared offline detection baseline."""

from __future__ import annotations

from io import BytesIO
from typing import Literal

import pandas as pd

from detection.baseline import build_baseline
from detection.cic_ids import prepare_cic_ids
from detection.unsw_nb15 import prepare_unsw_nb15


DatasetName = Literal["unsw_nb15", "cic_ids", "synthetic_ueba"]
MAX_ROWS = 250_000


def _read_csv(content: bytes, source: str) -> pd.DataFrame:
    try:
        frame = pd.read_csv(BytesIO(content), low_memory=False)
    except (pd.errors.ParserError, UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"{source} is not a readable CSV: {exc}") from exc
    if frame.empty:
        raise ValueError(f"{source} contains no data rows")
    if len(frame) > MAX_ROWS:
        raise ValueError(f"{source} exceeds the {MAX_ROWS:,}-row app limit")
    return frame


def analyze_detection_csv(
    dataset: DatasetName,
    train_csv: bytes,
    test_csv: bytes | None = None,
    *,
    seed: int = 42,
    threshold: float = 0.5,
) -> dict:
    """Train on labeled CSV data, score held-out rows, and return metrics/alerts.

    If test data is omitted, use a stratified 80/20 split. Uploaded content is
    processed for this request and is not retained or included in the audit log.
    """
    prepare = prepare_unsw_nb15 if dataset == "unsw_nb15" else prepare_cic_ids
    train_frame = _read_csv(train_csv, "training CSV")
    x_all, y_all = prepare(train_frame, "training CSV")

    if test_csv is None:
        from sklearn.model_selection import train_test_split

        x_train, x_test, y_train, y_test = train_test_split(
            x_all, y_all, test_size=0.2, random_state=seed, stratify=y_all
        )
        split = f"stratified 80/20 split (seed={seed})"
    else:
        test_frame = _read_csv(test_csv, "test CSV")
        x_train, y_train = x_all, y_all
        x_test, y_test = prepare(test_frame, "test CSV")
        x_test = x_test.reindex(columns=x_train.columns)
        split = "provided train/test CSV files"

    if y_train.nunique() != 2 or y_test.nunique() != 2:
        raise ValueError("training and test data must both contain normal and attack rows")

    from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score

    model = build_baseline(x_train)
    model.fit(x_train, y_train)
    probabilities = model.predict_proba(x_test)[:, 1]
    predictions = (probabilities >= threshold).astype("int8")
    flagged_positions = [i for i, value in enumerate(predictions) if value == 1]
    ranked_positions = sorted(flagged_positions, key=lambda i: probabilities[i], reverse=True)
    flagged_rows = [
        {
            "row_number": int(x_test.index[position]) + 2,
            "attack_probability": round(float(probabilities[position]), 6),
        }
        for position in ranked_positions[:100]
    ]

    return {
        "dataset": {
            "unsw_nb15": "UNSW-NB15",
            "cic_ids": "CIC-IDS",
            "synthetic_ueba": "synthetic UEBA",
        }[dataset],
        "baseline": "class-weighted logistic regression",
        "split": split,
        "positive_class": "attack",
        "threshold": threshold,
        "train_count": int(len(y_train)),
        "test_count": int(len(y_test)),
        "test_attack_rate": float(y_test.mean()),
        "predicted_attack_count": len(flagged_positions),
        "flagged_rows_returned": len(flagged_rows),
        "flagged_rows": flagged_rows,
        "precision": float(precision_score(y_test, predictions, zero_division=0)),
        "recall": float(recall_score(y_test, predictions, zero_division=0)),
        "f1": float(f1_score(y_test, predictions, zero_division=0)),
        "pr_auc_average_precision": float(average_precision_score(y_test, probabilities)),
    }
