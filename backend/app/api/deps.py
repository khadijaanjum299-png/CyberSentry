from fastapi import Depends
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.core.security import verify_api_key
from app.db.database import get_db


def require_db() -> AsyncIOMotorDatabase:
    return get_db()


AuthDep = Depends(verify_api_key)
DbDep = Depends(require_db)
