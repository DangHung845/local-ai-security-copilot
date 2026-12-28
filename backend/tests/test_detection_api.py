import asyncio
from io import StringIO
from types import SimpleNamespace

import httpx
import pandas as pd
import pytest

pytest.importorskip("multipart", reason="install backend requirements for multipart API support")

from app.api.routes import detection as detection_route
from app.services import detection_service
from app.api.routes import detection as detection_route
from app.main import app
from app.core.config import get_settings


@pytest.fixture(autouse=True)
def clear_settings_after_test():
    yield
    get_settings.cache_clear()


def inline_detection_worker(monkeypatch):
    async def inline(func, *args, **kwargs):
        return func(*args, **kwargs)
    monkeypatch.setattr(detection_route.asyncio, "to_thread", inline)


def test_detection_api_upload_returns_metrics_and_flagged_rows(monkeypatch):
    inline_detection_worker(monkeypatch)
    monkeypatch.setenv("API_KEYS", "test-user:test-user:user")
    get_settings.cache_clear()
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

    async def send():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            return await client.post(
                "/api/v1/detection/analyze", headers={"Authorization": "Bearer test-user"},
                data={"dataset": "synthetic_ueba", "seed": "7", "threshold": "0.5"},
                files={"data_file": ("ueba.csv", csv_data.getvalue(), "text/csv")},
            )
    response = asyncio.run(send())

    assert response.status_code == 200, response.text
    result = response.json()
    assert result["dataset"] == "synthetic UEBA"
    assert result["train_count"] == 48
    assert result["test_count"] == 12
    assert result["accuracy"] == 1.0
    assert result["f1"] == 1.0
    assert result["pr_auc_average_precision"] == 1.0
    assert result["predicted_attack_count"] > 0
    assert result["flagged_rows"]
    assert events[-1][0] == "detection_completed"


def test_detection_api_returns_accuracy_confusion_and_attack_type_recall(monkeypatch):
    inline_detection_worker(monkeypatch)
    monkeypatch.setenv("API_KEYS", "test-user:test-user:user")
    get_settings.cache_clear()
    rows = 80
    frame = pd.DataFrame(
        {
            "signal": [0.0] * 40 + [10.0] * 20 + [20.0] * 20,
            "timestamp": [f"2020-01-{1 + i // 4:02d}" for i in range(rows)],
            "Label": ["BENIGN"] * 40 + ["DoS"] * 20 + ["PortScan"] * 20,
        }
    )
    csv_data = StringIO()
    frame.to_csv(csv_data, index=False)
    monkeypatch.setattr(
        detection_route,
        "AuditLogger",
        lambda *_args, **_kwargs: SimpleNamespace(log=lambda *_args, **_kwargs: None),
    )
    async def send():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            return await client.post(
                "/api/v1/detection/analyze", headers={"Authorization": "Bearer test-user"},
                data={"dataset": "cic_ids", "seed": "11"},
                files={"data_file": ("flows.csv", csv_data.getvalue(), "text/csv")},
            )
    response = asyncio.run(send())

    assert response.status_code == 200, response.text
    result = response.json()
    assert "accuracy" in result
    assert result["confusion_matrix"]
    assert set(result["recall_by_attack_type"]) == {"DoS", "PortScan"}


def test_detection_api_supports_stratified_sampling_of_large_csv(monkeypatch):
    inline_detection_worker(monkeypatch)
    monkeypatch.setenv("API_KEYS", "test-user:test-user:user")
    get_settings.cache_clear()
    rows = 32
    frame = pd.DataFrame(
        {"risk_signal": [0.0] * 16 + [10.0] * 16, "label": [0] * 16 + [1] * 16}
    )
    csv_data = StringIO()
    frame.to_csv(csv_data, index=False)
    monkeypatch.setattr(detection_service, "MAX_ROWS", 16)
    monkeypatch.setattr(
        detection_route,
        "AuditLogger",
        lambda *_args, **_kwargs: SimpleNamespace(log=lambda *_args, **_kwargs: None),
    )
    async def send():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            return await client.post(
                "/api/v1/detection/analyze", headers={"Authorization": "Bearer test-user"},
                data={"dataset": "synthetic_ueba", "sample_rows": "16", "seed": "9"},
                files={"data_file": ("ueba.csv", csv_data.getvalue(), "text/csv")},
            )
    response = asyncio.run(send())

    assert response.status_code == 200, response.text
    assert response.json()["sampled_rows"] == 16


def test_detection_service_stratified_sampling_when_above_row_limit(monkeypatch):
    frame = pd.DataFrame(
        {"signal": range(40), "label": [0] * 20 + [1] * 20}
    )
    csv_data = StringIO()
    frame.to_csv(csv_data, index=False)
    monkeypatch.setattr(detection_service, "MAX_ROWS", 20)

    sampled, was_sampled = detection_service._read_csv(
        csv_data.getvalue().encode(), "test CSV", sample_rows=20, seed=4
    )

    assert was_sampled
    assert len(sampled) == 20
    assert sampled["label"].value_counts().to_dict() == {0: 10, 1: 10}
