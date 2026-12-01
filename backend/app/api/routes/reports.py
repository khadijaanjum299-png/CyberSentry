from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.api.deps import require_db
from app.core.config import get_settings
from app.core.security import verify_api_key
from app.services.report_generator import generate_incident_pdf_report

router = APIRouter(
    prefix="/reports",
    tags=["Reports"],
    dependencies=[Depends(verify_api_key)],
)


@router.get("")
async def list_reports(
    limit: int = Query(default=100, ge=1, le=300),
    is_demo: Optional[bool] = None,
    db: AsyncIOMotorDatabase = Depends(require_db),
):
    query = {}
    if is_demo is not None:
        query["is_demo"] = is_demo
    total = await db.reports.count_documents(query)
    docs = (
        await db.reports.find(query)
        .sort("generated_at", -1)
        .limit(limit)
        .to_list(length=limit)
    )
    for d in docs:
        d.pop("_id", None)
    return {"total": total, "items": docs}


@router.post("/generate/{incident_id}")
async def generate_report_for_incident(
    incident_id: str,
    db: AsyncIOMotorDatabase = Depends(require_db),
):
    inc = await db.incidents.find_one({"incident_id": incident_id})
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    record = await generate_incident_pdf_report(db, inc, auto_generated=False)
    record.pop("_id", None)
    return record


@router.get("/{report_id}/download")
async def download_report_pdf(
    report_id: str,
    db: AsyncIOMotorDatabase = Depends(require_db),
):
    record = await db.reports.find_one({"report_id": report_id})
    if not record:
        raise HTTPException(status_code=404, detail=f"Report '{report_id}' not found.")

    settings = get_settings()
    reports_root = Path(settings.REPORTS_DIR).resolve()
    file_path = Path(record["file_path"]).resolve()

    # Path traversal protection
    if reports_root not in file_path.parents or not file_path.exists():
        raise HTTPException(status_code=404, detail="Report PDF file could not be located on disk.")

    return FileResponse(
        path=str(file_path),
        media_type="application/pdf",
        filename=record["file_name"],
    )
