"""Load CIC-IDS2017 flow CSVs as a binary benign/attack task."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd


IDENTIFIER_COLUMNS = {"flow id", "source ip", "destination ip", "timestamp"}


def prepare_cic_ids(
    frame: pd.DataFrame, source: str = "CIC-IDS CSV"
) -> tuple[pd.DataFrame, pd.Series]:
    frame = frame.copy()
    frame.columns = [str(column).strip().lower() for column in frame.columns]
    if len(set(frame.columns)) != len(frame.columns):
        raise ValueError(f"{source}: duplicate column names after normalization")

    target = "label" if "label" in frame.columns else "attack_cat" if "attack_cat" in frame.columns else None
    if target is None:
        raise ValueError(f"{source}: expected a labeled 'Label' or 'attack_cat' column")
    raw = frame[target]
    numeric = pd.to_numeric(raw, errors="coerce")
    if numeric.notna().all():
        labels = (numeric != 0).astype("int8")
    else:
        categories = raw.fillna("").astype(str).str.strip().str.lower()
        if (categories == "").any():
            raise ValueError(f"{source}: label contains empty values")
        labels = (~categories.isin({"benign", "normal", "0"})).astype("int8")

    drop = {"label", "attack_cat"} | IDENTIFIER_COLUMNS
    features = frame.drop(columns=[column for column in drop if column in frame.columns])
    if features.empty:
        raise ValueError(f"{source}: no feature columns remain after dropping target/identifiers")
    # CIC flow exports can encode infinity as a feature value. Treat it as
    # missing so the estimator's train-fitted median imputer can handle it.
    numeric_columns = features.select_dtypes(include=["number"]).columns
    features.loc[:, numeric_columns] = features.loc[:, numeric_columns].replace(
        [np.inf, -np.inf], np.nan
    )
    return features, labels


def split_cic_ids_by_time(
    frame: pd.DataFrame, test_size: float = 0.2, source: str = "CIC-IDS CSV"
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Split CIC-IDS chronologically, keeping the latest flows for testing."""
    normalized = {str(column).strip().lower(): column for column in frame.columns}
    timestamp_column = normalized.get("timestamp")
    if timestamp_column is None:
        raise ValueError(f"{source}: time split requires a 'Timestamp' column")
    timestamps = pd.to_datetime(frame[timestamp_column], errors="coerce", dayfirst=True)
    if timestamps.isna().any():
        raise ValueError(f"{source}: timestamp contains invalid values")
    ordered = frame.assign(__cic_time=timestamps).sort_values("__cic_time", kind="stable")
    days = timestamps.dt.normalize().drop_duplicates().sort_values().reset_index(drop=True)
    split_at = int(len(days) * (1.0 - test_size))
    if split_at <= 0 or split_at >= len(days):
        raise ValueError(f"{source}: not enough rows for requested time split")
    test_start = days.iloc[split_at]
    train = ordered.loc[ordered["__cic_time"].dt.normalize() < test_start]
    test = ordered.loc[ordered["__cic_time"].dt.normalize() >= test_start]
    return train.drop(columns="__cic_time"), test.drop(columns="__cic_time")


def load_cic_ids(
    train_path: str | Path,
    test_path: str | Path | None = None,
) -> tuple[pd.DataFrame, pd.Series, pd.DataFrame, pd.Series]:
    """Load labeled CIC-IDS CSV(s), including CIC-IDS2017 flow exports."""
    train_path = Path(train_path)
    x_train, y_train = prepare_cic_ids(
        pd.read_csv(train_path, low_memory=False), str(train_path)
    )
    if test_path is None:
        return x_train, y_train, pd.DataFrame(columns=x_train.columns), pd.Series(dtype="int8")
    test_path = Path(test_path)
    x_test, y_test = prepare_cic_ids(
        pd.read_csv(test_path, low_memory=False), str(test_path)
    )
    return x_train, y_train, x_test.reindex(columns=x_train.columns), y_test
