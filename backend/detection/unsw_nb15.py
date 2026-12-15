"""Load labeled UNSW-NB15 CSV exports as a binary normal/attack task."""

from __future__ import annotations

from pathlib import Path

import pandas as pd


def _split_features_and_labels(frame: pd.DataFrame, path: Path) -> tuple[pd.DataFrame, pd.Series]:
    frame = frame.copy()
    frame.columns = [str(column).strip().lower() for column in frame.columns]
    if len(set(frame.columns)) != len(frame.columns):
        raise ValueError(f"{path}: duplicate column names after normalization")

    if "label" in frame.columns:
        labels = pd.to_numeric(frame["label"], errors="coerce")
        if labels.isna().any():
            raise ValueError(f"{path}: label must contain numeric values")
        labels = (labels != 0).astype("int8")
    elif "attack_cat" in frame.columns:
        categories = frame["attack_cat"].fillna("").astype(str).str.strip().str.lower()
        if (categories == "").any():
            raise ValueError(f"{path}: attack_cat contains empty labels")
        labels = (categories != "normal").astype("int8")
    else:
        raise ValueError(f"{path}: expected a 'label' or 'attack_cat' target column")

    # Exclude labels and the row identifier to prevent target leakage.
    drop = [name for name in ("label", "attack_cat", "id") if name in frame.columns]
    features = frame.drop(columns=drop)
    if features.empty:
        raise ValueError(f"{path}: no feature columns remain")
    return features, labels


def load_unsw_nb15(
    train_path: str | Path,
    test_path: str | Path | None = None,
) -> tuple[pd.DataFrame, pd.Series, pd.DataFrame, pd.Series]:
    """Load CSVs with headers; with no test path, return empty test values."""
    train_path = Path(train_path)
    x_train, y_train = _split_features_and_labels(
        pd.read_csv(train_path, low_memory=False), train_path
    )
    if test_path is None:
        return x_train, y_train, pd.DataFrame(columns=x_train.columns), pd.Series(dtype="int8")

    test_path = Path(test_path)
    x_test, y_test = _split_features_and_labels(
        pd.read_csv(test_path, low_memory=False), test_path
    )
    # Align optional columns; the model's training-fitted imputer handles missing values.
    return x_train, y_train, x_test.reindex(columns=x_train.columns), y_test
