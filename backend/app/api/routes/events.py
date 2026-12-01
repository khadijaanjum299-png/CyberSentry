import re
from typing import Optional

from fastapi import APIRouter, Depends, Query
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.api.deps import require_db
from app.core.security import verify_api_key

router = APIRouter(
    prefix="/events",
    tags=["Events"],
    dependencies=[Depends(verify_api_key)],
)


@router.get("")
async def list_events(
    limit: int = Query(default=100, ge=1, le=500),
    skip: int = Query(default=0, ge=0),
    source: Optional[str] = None,
    outcome: Optional[str] = None,
    is_demo: Optional[bool] = None,
    search: Optional[str] = None,
    db: AsyncIOMotorDatabase = Depends(require_db),
):
    query: dict = {}
    if source:
        query["source"] = source
    if outcome:
        query["outcome"] = outcome
    if is_demo is not None:
        query["is_demo"] = is_demo
    if search:
        safe_pattern = re.escape(search.strip())
        query["$or"] = [
            {"message": {"$regex": safe_pattern, "$options": "i"}},
            {"source_ip": {"$regex": safe_pattern, "$options": "i"}},
            {"username": {"$regex": safe_pattern, "$options": "i"}},
            {"host": {"$regex": safe_pattern, "$options": "i"}},
        ]

    total = await db.events.count_documents(query)
    docs = (
        await db.events.find(query)
        .sort("timestamp", -1)
        .skip(skip)
        .limit(limit)
        .to_list(length=limit)
    )
    for d in docs:
        d.pop("_id", None)

    return {"total": total, "items": docs}
