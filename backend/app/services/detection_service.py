"""Application service that runs the shared offline detection baseline."""

from __future__ import annotations

from io import BytesIO
from typing import Literal

import pandas as pd

from detection.baseline import build_baseline
from detection.cic_ids import prepare_cic_ids, split_cic_ids_by_time
from detection.metrics import calculate_detection_metrics
from detection.unsw_nb15 import prepare_unsw_nb15


DatasetName = Literal["unsw_nb15", "cic_ids", "synthetic_ueba"]
MAX_ROWS = 250_000


def _read_csv(
    content: bytes, source: str, *, sample_rows: int | None = None, seed: int = 42
) -> tuple[pd.DataFrame, bool]:
    try:
        frame = pd.read_csv(BytesIO(content), low_memory=False)
    except (pd.errors.ParserError, UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"{source} is not a readable CSV: {exc}") from exc
    if frame.empty:
        raise ValueError(f"{source} contains no data rows")
    sampled = False
    if len(frame) > MAX_ROWS:
        if sample_rows is None:
            raise ValueError(f"{source} exceeds the {MAX_ROWS:,}-row app limit; set sample_rows")
        if sample_rows < 2 or sample_rows > MAX_ROWS:
            raise ValueError(f"sample_rows must be between 2 and {MAX_ROWS:,}")
        target = next(
            (c for c in frame.columns if str(c).strip().lower() in {"label", "attack_cat"}),
            None,
        )
        if target is None:
            raise ValueError(f"{source} cannot be sampled: labeled target column is missing")
        from sklearn.model_selection import train_test_split

        try:
            frame, _ = train_test_split(
                frame, train_size=sample_rows, random_state=seed, stratify=frame[target]
            )
        except ValueError as exc:
            raise ValueError(f"{source} cannot be stratified to {sample_rows:,} rows: {exc}") from exc
        sampled = True
    return frame, sampled


def analyze_detection_csv(
    dataset: DatasetName,
    train_csv: bytes,
    test_csv: bytes | None = None,
    *,
    seed: int = 42,
    threshold: float = 0.5,
    split_strategy: str = "random",
    sample_rows: int | None = None,
) -> dict:
    """Train on labeled CSV data, score held-out rows, and return metrics/alerts.

    If test data is omitted, use a stratified 80/20 split. Uploaded content is
    processed for this request and is not retained or included in the audit log.
    """
    prepare = prepare_unsw_nb15 if dataset == "unsw_nb15" else prepare_cic_ids
    if split_strategy == "time" and (dataset != "cic_ids" or test_csv is not None):
        raise ValueError("time split requires a single CIC-IDS training CSV without test_file")
    train_frame, sampled = _read_csv(train_csv, "training CSV", sample_rows=sample_rows, seed=seed)
    sampled_row_count = len(train_frame) if sampled else None
    x_all, y_all = prepare(train_frame, "training CSV")

    if test_csv is None:
        if split_strategy == "time":
            if dataset != "cic_ids":
                raise ValueError("time split is only supported for CIC-IDS")
            train_frame, test_frame = split_cic_ids_by_time(train_frame, source="training CSV")
            x_train, y_train = prepare(train_frame, "training CSV")
            x_test, y_test = prepare(test_frame, "test CSV")
            split = "chronological day-based split (latest 20% of days held out)"
        else:
            from sklearn.model_selection import train_test_split

            x_train, x_test, y_train, y_test, train_frame, test_frame = train_test_split(
                x_all, y_all, train_frame, test_size=0.2, random_state=seed, stratify=y_all
            )
            split = f"stratified 80/20 split (seed={seed})"
    else:
        test_frame, test_sampled = _read_csv(
            test_csv, "test CSV", sample_rows=sample_rows, seed=seed
        )
        sampled = sampled or test_sampled
        if test_sampled:
            sampled_row_count = (sampled_row_count or 0) + len(test_frame)
        x_train, y_train = x_all, y_all
        x_test, y_test = prepare(test_frame, "test CSV")
        x_test = x_test.reindex(columns=x_train.columns)
        split = "provided train/test CSV files"

    if y_train.nunique() != 2 or y_test.nunique() != 2:
        raise ValueError("training and test data must both contain normal and attack rows")

    model = build_baseline(x_train)
    model.fit(x_train, y_train)
    probabilities = model.predict_proba(x_test)[:, 1]
    metrics = calculate_detection_metrics(
        y_test,
        probabilities,
        threshold=threshold,
        attack_types=(
            _attack_types(test_frame)
            if dataset == "cic_ids"
            or any(
                str(column).strip().lower() == "attack_cat" for column in test_frame
            )
            else None
        ),
    )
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
        "sampled_rows": sampled_row_count,
        "test_attack_rate": float(y_test.mean()),
        "predicted_attack_count": len(flagged_positions),
        "flagged_rows_returned": len(flagged_rows),
        "flagged_rows": flagged_rows,
        **metrics,
    }


def _attack_types(frame: pd.DataFrame) -> list[str]:
    target = next((c for c in frame.columns if str(c).strip().lower() == "attack_cat"), None)
    if target is None:
        target = next(c for c in frame.columns if str(c).strip().lower() == "label")
    values = frame[target]
    numeric = pd.to_numeric(values, errors="coerce")
    if numeric.notna().all():
        return ["attack" if value != 0 else "BENIGN" for value in numeric]
    return values.fillna("").astype(str).str.strip().tolist()
