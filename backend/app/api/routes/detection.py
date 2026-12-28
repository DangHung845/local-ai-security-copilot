"""API endpoints that connect dataset baselines to the running copilot app."""

import asyncio
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile

from app.core.audit import AuditLogger
from app.core.auth import current_principal
from app.core.config import get_settings
from app.services.detection_service import analyze_detection_csv

router = APIRouter(dependencies=[Depends(current_principal)])
MAX_UPLOAD_BYTES = 256 * 1024 * 1024


async def _read_csv_upload(file: UploadFile, field_name: str) -> bytes:
    if file.filename and not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=415, detail=f"{field_name} must be a .csv file")
    content = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="CSV upload exceeds the 256 MiB limit")
    if not content:
        raise HTTPException(status_code=422, detail=f"{field_name} is empty")
    return content


@router.post("/detection/analyze")
async def analyze_dataset(
    dataset: Literal["unsw_nb15", "cic_ids", "synthetic_ueba"] = Form(...),
    data_file: UploadFile = File(..., description="Labeled CSV used for training or a stratified split"),
    test_file: UploadFile | None = File(None, description="Optional labeled held-out test CSV"),
    seed: int = Form(42, ge=0, le=2_147_483_647),
    threshold: float = Form(0.5, gt=0.0, lt=1.0),
    split_strategy: Literal["random", "time"] = Form("random"),
    sample_rows: int | None = Form(None, ge=2, le=250_000),
):
    """Run the selected detection baseline against uploaded, labeled CSV data.

    Upload data from an authorized lab/benchmark. Files are not retained after
    the request, and their contents are not written to audit logs.
    """
    train_csv = await _read_csv_upload(data_file, "data_file")
    test_csv = await _read_csv_upload(test_file, "test_file") if test_file else None
    try:
        report = await asyncio.to_thread(
            analyze_detection_csv,
            dataset,
            train_csv,
            test_csv,
            seed=seed,
            threshold=threshold,
            split_strategy=split_strategy,
            sample_rows=sample_rows,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ImportError as exc:
        raise HTTPException(status_code=503, detail="Detection dependencies are unavailable.") from exc
    except Exception as exc:
        AuditLogger(get_settings().audit_log_path).log(
            "detection_failed", f"dataset={dataset}", error_type=type(exc).__name__
        )
        raise HTTPException(
            status_code=422,
            detail=f"Could not process detection dataset ({type(exc).__name__}).",
        ) from exc

    AuditLogger(get_settings().audit_log_path).log(
        "detection_completed",
        f"dataset={dataset}",
        train_count=report["train_count"],
        test_count=report["test_count"],
        flagged_count=report["predicted_attack_count"],
        f1=report["f1"],
        accuracy=report["accuracy"],
        pr_auc_average_precision=report["pr_auc_average_precision"],
        threshold=threshold,
    )
    return report
