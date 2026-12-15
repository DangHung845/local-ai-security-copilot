"""Load labeled UNSW-NB15 CSV exports as a binary normal/attack task."""

from __future__ import annotations

from pathlib import Path

import pandas as pd


def prepare_unsw_nb15(
    frame: pd.DataFrame, source: str = "UNSW-NB15 CSV"
) -> tuple[pd.DataFrame, pd.Series]:
    frame = frame.copy()
    frame.columns = [str(column).strip().lower() for column in frame.columns]
    if len(set(frame.columns)) != len(frame.columns):
        raise ValueError(f"{source}: duplicate column names after normalization")

    if "label" in frame.columns:
        labels = pd.to_numeric(frame["label"], errors="coerce")
        if labels.isna().any():
            raise ValueError(f"{source}: label must contain numeric values")
        labels = (labels != 0).astype("int8")
    elif "attack_cat" in frame.columns:
        categories = frame["attack_cat"].fillna("").astype(str).str.strip().str.lower()
        if (categories == "").any():
            raise ValueError(f"{source}: attack_cat contains empty labels")
        labels = (categories != "normal").astype("int8")
    else:
        raise ValueError(f"{source}: expected a 'label' or 'attack_cat' target column")

    # Exclude labels and the row identifier to prevent target leakage.
    drop = [name for name in ("label", "attack_cat", "id") if name in frame.columns]
    features = frame.drop(columns=drop)
    if features.empty:
        raise ValueError(f"{source}: no feature columns remain")
    return features, labels


def load_unsw_nb15(
    train_path: str | Path,
    test_path: str | Path | None = None,
) -> tuple[pd.DataFrame, pd.Series, pd.DataFrame, pd.Series]:
    """Load CSVs with headers; with no test path, return empty test values."""
    train_path = Path(train_path)
    x_train, y_train = prepare_unsw_nb15(
        pd.read_csv(train_path, low_memory=False), str(train_path)
    )
    if test_path is None:
        return x_train, y_train, pd.DataFrame(columns=x_train.columns), pd.Series(dtype="int8")

    test_path = Path(test_path)
    x_test, y_test = prepare_unsw_nb15(
        pd.read_csv(test_path, low_memory=False), str(test_path)
    )
    # Align optional columns; the model's training-fitted imputer handles missing values.
    return x_train, y_train, x_test.reindex(columns=x_train.columns), y_test
