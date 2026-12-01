import asyncio
import logging
import platform
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from motor.motor_asyncio import AsyncIOMotorDatabase
from pymongo.errors import DuplicateKeyError

from app.core.config import get_settings
from app.db.database import db_manager, get_db
from app.services.ai_investigator import investigate_incident
from app.services.detection_engine import run_detection_rules
from app.services.log_collector import collect_system_logs
from app.services.report_generator import generate_incident_pdf_report

logger = logging.getLogger("cybersentry.worker")


async def ingest_events_into_db(db: AsyncIOMotorDatabase, events: List[Dict[str, Any]]) -> int:
    """Insert only new events (deduplicated by event_uid). Returns count of inserted events."""
    inserted = 0
    for ev in events:
        try:
            await db.events.insert_one(ev)
            inserted += 1
        except DuplicateKeyError:
            continue
    return inserted


async def process_pipeline_on_unprocessed(db: AsyncIOMotorDatabase) -> Dict[str, int]:
    """Run detection -> AI investigation -> automated PDF report generation for new incidents."""
    created_incidents = await run_detection_rules(db)
    investigated_count = 0
    reports_count = 0

    for inc in created_incidents:
        ai_result = await investigate_incident(inc)
        inc["ai_investigation"] = ai_result
        now = datetime.now(timezone.utc)
        await db.incidents.update_one(
            {"incident_id": inc["incident_id"]},
            {
                "$set": {
                    "ai_investigation": ai_result,
                    "status": "Investigated - Pending Human Approval",
                    "updated_at": now,
                }
            },
        )
        investigated_count += 1

        # Automatically generate PDF report for qualifying incidents (Medium, High, Critical, or all detected)
        if inc["severity"] in {"Medium", "High", "Critical", "Low"}:
            inc["status"] = "Investigated - Pending Human Approval"
            await generate_incident_pdf_report(db, inc, auto_generated=True)
            reports_count += 1

    return {
        "incidents_created": len(created_incidents),
        "incidents_investigated": investigated_count,
        "reports_generated": reports_count,
    }


class MonitorWorker:
    """Background async worker managing periodic log collection, detection, AI triage, and reporting."""

    def __init__(self) -> None:
        settings = get_settings()
        self.enabled: bool = settings.MONITOR_AUTO_START
        self.interval_seconds: int = settings.MONITOR_INTERVAL_SECONDS
        self.source_mode: str = settings.MONITOR_SOURCE_MODE
        self.windows_channel: str = settings.WINDOWS_EVENT_CHANNEL
        self.linux_auth_path: str = settings.LINUX_AUTH_LOG_PATH
        self.watched_log_file: Optional[str] = settings.WATCHED_LOG_FILE or None

        self.running_now: bool = False
        self.last_run_at: Optional[datetime] = None
        self.last_status: str = "idle"
        self.last_error: Optional[str] = None
        self.total_cycles: int = 0
        self.events_collected_last_cycle: int = 0
        self.incidents_created_last_cycle: int = 0

        self._task: Optional[asyncio.Task[None]] = None
        self._lock = asyncio.Lock()

    async def start(self) -> None:
        self.enabled = True
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._loop(), name="cybersentry-monitor-loop")
        logger.info("Automated log monitoring started (interval=%ss)", self.interval_seconds)

    async def stop(self) -> None:
        self.enabled = False
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None
        self.last_status = "stopped"
        logger.info("Automated log monitoring stopped.")

    async def _loop(self) -> None:
        while self.enabled:
            await self.run_cycle_once()
            await asyncio.sleep(self.interval_seconds)

    async def run_cycle_once(self) -> Dict[str, Any]:
        async with self._lock:
            self.running_now = True
            self.last_status = "running"
            try:
                db = get_db()
                events, warn_err = await collect_system_logs(
                    source_mode=self.source_mode,
                    windows_channel=self.windows_channel,
                    linux_auth_path=self.linux_auth_path,
                    watched_log_file=self.watched_log_file,
                )
                inserted = await ingest_events_into_db(db, events)
                pipeline_stats = await process_pipeline_on_unprocessed(db)

                self.last_run_at = datetime.now(timezone.utc)
                self.total_cycles += 1
                self.events_collected_last_cycle = inserted
                self.incidents_created_last_cycle = pipeline_stats["incidents_created"]
                self.last_error = warn_err
                self.last_status = "warning" if warn_err else "healthy"

                await db.monitor_state.update_one(
                    {"_id": "default"},
                    {
                        "$set": {
                            "enabled": self.enabled,
                            "interval_seconds": self.interval_seconds,
                            "source_mode": self.source_mode,
                            "last_run_at": self.last_run_at,
                            "last_status": self.last_status,
                            "last_error": self.last_error,
                            "total_cycles": self.total_cycles,
                        }
                    },
                    upsert=True,
                )

                return {
                    "events_fetched": len(events),
                    "events_inserted": inserted,
                    **pipeline_stats,
                    "warning": warn_err,
                }
            except Exception as exc:
                self.last_run_at = datetime.now(timezone.utc)
                self.last_status = "error"
                self.last_error = str(exc)
                logger.exception("Error in monitoring cycle: %s", exc)
                return {"error": str(exc)}
            finally:
                self.running_now = False

    def get_status(self) -> Dict[str, Any]:
        settings = get_settings()
        return {
            "enabled": self.enabled,
            "running_now": self.running_now,
            "interval_seconds": self.interval_seconds,
            "source_mode": self.source_mode,
            "windows_channel": self.windows_channel,
            "watched_log_file": self.watched_log_file,
            "os_platform": platform.system(),
            "last_run_at": self.last_run_at,
            "last_status": self.last_status,
            "last_error": self.last_error,
            "total_cycles": self.total_cycles,
            "events_collected_last_cycle": self.events_collected_last_cycle,
            "incidents_created_last_cycle": self.incidents_created_last_cycle,
            "ai_mode": "openai" if settings.openai_configured else "offline_rule_based",
            "db_mode": db_manager.mode,
        }


monitor_worker = MonitorWorker()
