import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.api.deps import require_db
from app.core.config import get_settings
from app.core.security import validate_uploaded_file, verify_api_key
from app.models.schemas import MonitorConfigUpdate, MonitorStatusResponse
from app.services.log_collector import normalize_event, parse_uploaded_log_bytes
from app.services.monitor_worker import (
    ingest_events_into_db,
    monitor_worker,
    process_pipeline_on_unprocessed,
)

router = APIRouter(
    prefix="/monitoring",
    tags=["Monitoring"],
    dependencies=[Depends(verify_api_key)],
)


@router.get("/status", response_model=MonitorStatusResponse)
async def get_monitoring_status():
    return monitor_worker.get_status()


@router.post("/start", response_model=MonitorStatusResponse)
async def start_monitoring():
    await monitor_worker.start()
    return monitor_worker.get_status()


@router.post("/stop", response_model=MonitorStatusResponse)
async def stop_monitoring():
    await monitor_worker.stop()
    return monitor_worker.get_status()


@router.post("/run-once")
async def trigger_monitoring_cycle():
    result = await monitor_worker.run_cycle_once()
    return {"cycle_result": result, "status": monitor_worker.get_status()}


@router.put("/config", response_model=MonitorStatusResponse)
async def update_monitoring_config(payload: MonitorConfigUpdate):
    if payload.interval_seconds is not None:
        monitor_worker.interval_seconds = payload.interval_seconds
    if payload.source_mode is not None:
        monitor_worker.source_mode = payload.source_mode
    if payload.windows_channel is not None:
        monitor_worker.windows_channel = payload.windows_channel
    if payload.watched_log_file is not None:
        monitor_worker.watched_log_file = payload.watched_log_file.strip() or None
    return monitor_worker.get_status()


@router.post("/upload")
async def upload_log_file(
    file: UploadFile = File(...),
    is_demo: bool = False,
    db: AsyncIOMotorDatabase = Depends(require_db),
):
    settings = get_settings()
    content = await file.read()
    safe_name = validate_uploaded_file(
        file.filename or "",
        content,
        max_size_mb=settings.MAX_UPLOAD_SIZE_MB,
    )

    try:
        parsed_events = parse_uploaded_log_bytes(safe_name, content, is_demo=is_demo)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to parse uploaded log file: {exc}")

    if not parsed_events:
        raise HTTPException(status_code=400, detail="No valid log events found in uploaded file.")

    inserted = await ingest_events_into_db(db, parsed_events)
    pipeline = await process_pipeline_on_unprocessed(db)

    return {
        "filename": safe_name,
        "events_parsed": len(parsed_events),
        "events_inserted": inserted,
        "duplicates_skipped": len(parsed_events) - inserted,
        "is_demo": is_demo,
        **pipeline,
    }


@router.post("/demo-inject")
async def inject_demo_attack_data(
    scenario: Optional[str] = "brute_force_and_tamper",
    db: AsyncIOMotorDatabase = Depends(require_db),
):
    """
    Inject clearly labeled sample/demo security logs for testing and academic demonstration.
    All records are tagged with is_demo=True.
    """
    now = datetime.now(timezone.utc)
    demo_records = [
        {
            "timestamp": (now - timedelta(minutes=8)).isoformat(),
            "event_id": 4624,
            "source": "demo_generator",
            "channel": "Demo:Security",
            "host": "CORP-WS-014",
            "username": "alice.martin",
            "source_ip": "10.0.12.24",
            "logon_type": 2,
            "message": "[DEMO] Normal interactive workstation logon.",
        },
        {
            "timestamp": (now - timedelta(minutes=6, seconds=40)).isoformat(),
            "event_id": 4625,
            "source": "demo_generator",
            "channel": "Demo:Security",
            "host": "AUTH-DC-02",
            "username": "finance_lead",
            "source_ip": "185.220.101.42",
            "logon_type": 10,
            "message": "[DEMO] An account failed to log on via RDP (bad password).",
        },
        {
            "timestamp": (now - timedelta(minutes=6, seconds=30)).isoformat(),
            "event_id": 4625,
            "source": "demo_generator",
            "channel": "Demo:Security",
            "host": "AUTH-DC-02",
            "username": "finance_lead",
            "source_ip": "185.220.101.42",
            "logon_type": 10,
            "message": "[DEMO] An account failed to log on via RDP (bad password).",
        },
        {
            "timestamp": (now - timedelta(minutes=6, seconds=20)).isoformat(),
            "event_id": 4625,
            "source": "demo_generator",
            "channel": "Demo:Security",
            "host": "AUTH-DC-02",
            "username": "finance_lead",
            "source_ip": "185.220.101.42",
            "logon_type": 10,
            "message": "[DEMO] An account failed to log on via RDP (bad password).",
        },
        {
            "timestamp": (now - timedelta(minutes=6, seconds=10)).isoformat(),
            "event_id": 4625,
            "source": "demo_generator",
            "channel": "Demo:Security",
            "host": "AUTH-DC-02",
            "username": "finance_lead",
            "source_ip": "185.220.101.42",
            "logon_type": 10,
            "message": "[DEMO] An account failed to log on via RDP (bad password).",
        },
        {
            "timestamp": (now - timedelta(minutes=6)).isoformat(),
            "event_id": 4625,
            "source": "demo_generator",
            "channel": "Demo:Security",
            "host": "AUTH-DC-02",
            "username": "finance_lead",
            "source_ip": "185.220.101.42",
            "logon_type": 10,
            "message": "[DEMO] An account failed to log on via RDP (bad password).",
        },
        {
            "timestamp": (now - timedelta(minutes=5, seconds=15)).isoformat(),
            "event_id": 4624,
            "source": "demo_generator",
            "channel": "Demo:Security",
            "host": "AUTH-DC-02",
            "username": "finance_lead",
            "source_ip": "185.220.101.42",
            "logon_type": 10,
            "message": "[DEMO] Account successfully logged on via RDP following prior failures.",
        },
        {
            "timestamp": (now - timedelta(minutes=4)).isoformat(),
            "event_id": 4732,
            "source": "demo_generator",
            "channel": "Demo:Security",
            "host": "AUTH-DC-02",
            "username": "temp_support",
            "source_ip": "185.220.101.42",
            "message": "[DEMO] A member was added to a security-enabled local group: Administrators.",
        },
        {
            "timestamp": (now - timedelta(minutes=3)).isoformat(),
            "event_id": 1102,
            "source": "demo_generator",
            "channel": "Demo:Security",
            "host": "FIN-SRV-02",
            "username": "svc_backup",
            "source_ip": "45.155.205.91",
            "message": "[DEMO] The security audit log was cleared.",
        },
    ]

    if scenario == "linux_ssh":
        sample_file = Path(__file__).resolve().parents[4] / "sample_logs" / "linux_auth_sample.log"
        if sample_file.exists():
            parsed = parse_uploaded_log_bytes(sample_file.name, sample_file.read_bytes(), is_demo=True)
        else:
            parsed = [
                normalize_event(r, default_source="demo_generator", default_channel="Demo:Security", is_demo=True)
                for r in demo_records
            ]
    else:
        parsed = [
            normalize_event(r, default_source="demo_generator", default_channel="Demo:Security", is_demo=True)
            for r in demo_records
        ]

    inserted = await ingest_events_into_db(db, parsed)
    pipeline = await process_pipeline_on_unprocessed(db)

    return {
        "message": "Demo security logs injected and processed.",
        "is_demo": True,
        "events_generated": len(parsed),
        "events_inserted": inserted,
        **pipeline,
    }


@router.delete("/demo-data")
async def clear_demo_data(db: AsyncIOMotorDatabase = Depends(require_db)):
    ev_res = await db.events.delete_many({"is_demo": True})
    inc_res = await db.incidents.delete_many({"is_demo": True})
    rpt_docs = await db.reports.find({"is_demo": True}).to_list(length=500)
    for r in rpt_docs:
        p = Path(r.get("file_path", ""))
        if p.exists() and p.is_file():
            p.unlink(missing_ok=True)
    rpt_res = await db.reports.delete_many({"is_demo": True})

    return {
        "deleted_events": ev_res.deleted_count,
        "deleted_incidents": inc_res.deleted_count,
        "deleted_reports": rpt_res.deleted_count,
    }
