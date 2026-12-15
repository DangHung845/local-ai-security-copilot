"""Generate reproducible, CERT/UEBA-inspired synthetic activity records.

These are simulated user behavior events for pipeline demos, not real CERT
data and not a substitute for an externally validated benchmark.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import pandas as pd


def generate_records(rows: int, attack_rate: float, seed: int) -> pd.DataFrame:
    if rows < 20:
        raise ValueError("rows must be at least 20")
    if not 0 < attack_rate < 1:
        raise ValueError("attack_rate must be between 0 and 1")
    rng = np.random.default_rng(seed)
    attack = rng.random(rows) < attack_rate

    # Correlated but noisy activity signals; no single field directly encodes
    # the target. Labels represent simulated policy-defined anomalous sessions.
    after_hours = rng.binomial(1, np.where(attack, 0.62, 0.12))
    failed_logins = rng.poisson(np.where(attack, 3.2, 0.25))
    unique_hosts = rng.poisson(np.where(attack, 8.0, 2.0)) + 1
    outbound_mb = rng.lognormal(np.where(attack, 3.1, 1.8), 0.9)
    sensitive_reads = rng.poisson(np.where(attack, 3.4, 0.35))
    new_device = rng.binomial(1, np.where(attack, 0.48, 0.08))
    privilege_changes = rng.binomial(1, np.where(attack, 0.26, 0.015))
    geo_distance = rng.gamma(np.where(attack, 3.0, 1.2), np.where(attack, 1500.0, 120.0))
    session_minutes = rng.lognormal(np.where(attack, 3.6, 3.0), 0.65)
    account_age_days = rng.integers(1, 3650, size=rows)
    department = rng.choice(["finance", "engineering", "hr", "sales", "it"], rows)
    role = rng.choice(["analyst", "developer", "manager", "support", "admin"], rows)

    # Add some ordinary noisy outliers and leave some anomalous behavior subtle.
    noisy = rng.random(rows) < 0.025
    failed_logins[noisy] += rng.integers(3, 9, size=noisy.sum())
    outbound_mb[noisy] *= rng.uniform(3, 12, size=noisy.sum())

    return pd.DataFrame(
        {
            "after_hours": after_hours,
            "failed_logins_1h": failed_logins,
            "unique_hosts_1h": unique_hosts,
            "outbound_mb": outbound_mb.round(3),
            "sensitive_reads_1h": sensitive_reads,
            "new_device": new_device,
            "privilege_changes_1h": privilege_changes,
            "geo_distance_km": geo_distance.round(2),
            "session_minutes": session_minutes.round(2),
            "account_age_days": account_age_days,
            "department": department,
            "role": role,
            "label": attack.astype("int8"),
        }
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("data/synthetic_ueba.csv"))
    parser.add_argument("--rows", type=int, default=5000)
    parser.add_argument("--attack-rate", type=float, default=0.08)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    records = generate_records(args.rows, args.attack_rate, args.seed)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    records.to_csv(args.output, index=False)
    print(f"Wrote {len(records)} synthetic UEBA records to {args.output}")
    print(f"Attack rows: {int(records['label'].sum())} ({records['label'].mean():.1%})")


if __name__ == "__main__":
    main()
