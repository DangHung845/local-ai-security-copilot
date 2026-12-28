"""Evaluate a class-weighted logistic regression baseline on detection data.

Supports UNSW-NB15, CIC-IDS, and generated synthetic UEBA CSVs. PR-AUC is
reported as average precision (AP), the standard summary of the
non-interpolated precision-recall curve.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from detection.cic_ids import load_cic_ids, prepare_cic_ids, split_cic_ids_by_time
from detection.baseline import build_baseline
from detection.metrics import calculate_detection_metrics
from detection.unsw_nb15 import load_unsw_nb15


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset",
        choices=("unsw_nb15", "cic_ids", "synthetic_ueba"),
        default="unsw_nb15",
        help="Dataset loader (default: unsw_nb15)",
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--data", type=Path, help="One labeled CSV; stratified 80/20 split")
    source.add_argument("--train", type=Path, help="Labeled dataset training CSV")
    parser.add_argument("--test", type=Path, help="Test CSV; required with --train")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--split", choices=("random", "time"), default="random",
        help="CIC-IDS single-file split strategy; time holds out the latest 20%% of days",
    )
    parser.add_argument("--output", type=Path, help="Optional JSON report path")
    args = parser.parse_args()
    if args.data and args.test:
        parser.error("--test can only be used with --train")
    if args.train and not args.test:
        parser.error("--train requires --test; use --data for a single CSV")
    if args.split == "time" and (args.dataset != "cic_ids" or not args.data):
        parser.error("--split time requires --dataset cic_ids and --data")

    if args.data:
        source_frame = pd.read_csv(args.data, low_memory=False)
        if args.split == "time":
            train_frame, test_frame = split_cic_ids_by_time(
                source_frame, source=str(args.data)
            )
            x_train, y_train = prepare_cic_ids(train_frame, str(args.data))
            x_test, y_test = prepare_cic_ids(test_frame, str(args.data))
            split = "chronological day-based split (latest 20% of days held out)"
        else:
            loader = load_unsw_nb15 if args.dataset == "unsw_nb15" else load_cic_ids
            x_all, y_all, _, _ = loader(args.data)
            x_train, x_test, y_train, y_test = train_test_split(
                x_all, y_all, test_size=0.2, random_state=args.seed, stratify=y_all
            )
            split = f"stratified 80/20 split (seed={args.seed})"
            test_frame = source_frame.loc[x_test.index]
        source_label = str(args.data)
    else:
        loader = load_unsw_nb15 if args.dataset == "unsw_nb15" else load_cic_ids
        x_train, y_train, x_test, y_test = loader(args.train, args.test)
        source_label = f"train={args.train}, test={args.test}"
        split = "provided train/test files"
        test_frame = pd.read_csv(args.test, low_memory=False)

    if y_train.nunique() != 2 or y_test.nunique() != 2:
        raise SystemExit("Train and test data must both contain normal and attack rows")

    model = build_baseline(x_train)
    model.fit(x_train, y_train)
    probabilities = model.predict_proba(x_test)[:, 1]
    attack_types = None
    if args.dataset == "cic_ids" or any(
        str(column).strip().lower() == "attack_cat" for column in test_frame.columns
    ):
        target = next(
            (
                column
                for column in test_frame.columns
                if str(column).strip().lower() == "attack_cat"
            ),
            None,
        )
        if target is None:
            target = next(column for column in test_frame.columns if str(column).strip().lower() == "label")
        raw_types = test_frame[target]
        numeric_types = pd.to_numeric(raw_types, errors="coerce")
        attack_types = (
            ["attack" if value != 0 else "BENIGN" for value in numeric_types]
            if numeric_types.notna().all()
            else raw_types.fillna("").astype(str).str.strip().tolist()
        )
    metrics = calculate_detection_metrics(
        y_test, probabilities, threshold=0.5, attack_types=attack_types
    )
    report = {
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset": {"unsw_nb15": "UNSW-NB15", "cic_ids": "CIC-IDS", "synthetic_ueba": "synthetic UEBA"}[args.dataset],
        "source": source_label,
        "split": split,
        "baseline": "class-weighted logistic regression",
        "positive_class": "attack",
        "threshold": 0.5,
        "train_count": int(len(y_train)),
        "test_count": int(len(y_test)),
        "test_attack_rate": float(y_test.mean()),
        **metrics,
    }
    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    print(rendered)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
