import re
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.api.deps import require_db
from app.core.security import verify_api_key
from app.models.schemas import IncidentStatusUpdate
from app.services.ai_investigator import investigate_incident

router = APIRouter(
    prefix="/incidents",
    tags=["Incidents"],
    dependencies=[Depends(verify_api_key)],
)


@router.get("")
async def list_incidents(
    limit: int = Query(default=100, ge=1, le=300),
    severity: Optional[str] = None,
    status: Optional[str] = None,
    is_demo: Optional[bool] = None,
    search: Optional[str] = None,
    db: AsyncIOMotorDatabase = Depends(require_db),
):
    query: dict = {}
    if severity:
        query["severity"] = severity
    if status:
        query["status"] = status
    if is_demo is not None:
        query["is_demo"] = is_demo
    if search:
        safe = re.escape(search.strip())
        query["$or"] = [
            {"incident_id": {"$regex": safe, "$options": "i"}},
            {"title": {"$regex": safe, "$options": "i"}},
            {"source_ip": {"$regex": safe, "$options": "i"}},
            {"username": {"$regex": safe, "$options": "i"}},
        ]

    total = await db.incidents.count_documents(query)
    docs = (
        await db.incidents.find(query)
        .sort("detected_at", -1)
        .limit(limit)
        .to_list(length=limit)
    )
    for d in docs:
        d.pop("_id", None)
    return {"total": total, "items": docs}


@router.get("/{incident_id}")
async def get_incident_detail(
    incident_id: str,
    db: AsyncIOMotorDatabase = Depends(require_db),
):
    doc = await db.incidents.find_one({"incident_id": incident_id})
    if not doc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    doc.pop("_id", None)
    return doc


@router.post("/{incident_id}/investigate")
async def re_investigate_incident(
    incident_id: str,
    db: AsyncIOMotorDatabase = Depends(require_db),
):
    doc = await db.incidents.find_one({"incident_id": incident_id})
    if not doc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")

    ai_result = await investigate_incident(doc)
    now = datetime.now(timezone.utc)
    new_status = doc.get("status")
    if new_status == "Open - Pending Review":
        new_status = "Investigated - Pending Human Approval"

    await db.incidents.update_one(
        {"incident_id": incident_id},
        {
            "$set": {
                "ai_investigation": ai_result,
                "status": new_status,
                "updated_at": now,
            }
        },
    )
    updated = await db.incidents.find_one({"incident_id": incident_id})
    if updated:
        updated.pop("_id", None)
    return updated


@router.patch("/{incident_id}/status")
async def update_incident_status(
    incident_id: str,
    payload: IncidentStatusUpdate,
    db: AsyncIOMotorDatabase = Depends(require_db),
):
    """
    Human-in-the-loop analyst decision endpoint.
    Records human approval/resolution without executing destructive OS/firewall actions.
    """
    doc = await db.incidents.find_one({"incident_id": incident_id})
    if not doc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")

    update_fields: dict = {
        "status": payload.status,
        "updated_at": datetime.now(timezone.utc),
    }
    if payload.analyst_notes is not None:
        update_fields["analyst_notes"] = payload.analyst_notes

    await db.incidents.update_one({"incident_id": incident_id}, {"$set": update_fields})
    updated = await db.incidents.find_one({"incident_id": incident_id})
    if updated:
        updated.pop("_id", None)
    return updated
