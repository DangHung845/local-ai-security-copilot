from io import StringIO
from types import SimpleNamespace

import pandas as pd
import pytest

pytest.importorskip("multipart", reason="install backend requirements for multipart API support")

from fastapi.testclient import TestClient

from app.api.routes import detection as detection_route
from app.main import app


def test_detection_api_upload_returns_metrics_and_flagged_rows(monkeypatch):
    # Make attacks separable while retaining enough examples for a stratified split.
    rows = 60
    labels = [0] * 30 + [1] * 30
    frame = pd.DataFrame(
        {
            "risk_signal": [0.0] * 30 + [10.0] * 30,
            "event_count": [1] * 30 + [9] * 30,
            "label": labels,
        }
    )
    csv_data = StringIO()
    frame.to_csv(csv_data, index=False)
    events = []
    monkeypatch.setattr(
        detection_route,
        "AuditLogger",
        lambda *_args, **_kwargs: SimpleNamespace(
            log=lambda event, *args, **kwargs: events.append((event, kwargs))
        ),
    )

    with TestClient(app) as client:
        response = client.post(
            "/api/v1/detection/analyze",
            data={"dataset": "synthetic_ueba", "seed": "7", "threshold": "0.5"},
            files={"data_file": ("ueba.csv", csv_data.getvalue(), "text/csv")},
        )

    assert response.status_code == 200, response.text
    result = response.json()
    assert result["dataset"] == "synthetic UEBA"
    assert result["train_count"] == 48
    assert result["test_count"] == 12
    assert result["f1"] == 1.0
    assert result["pr_auc_average_precision"] == 1.0
    assert result["predicted_attack_count"] > 0
    assert result["flagged_rows"]
    assert events[-1][0] == "detection_completed"
