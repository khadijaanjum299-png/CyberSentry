from datetime import datetime, timezone

from fastapi import APIRouter

from app.core.config import get_settings
from app.db.database import db_manager
from app.services.monitor_worker import monitor_worker

router = APIRouter(tags=["Health"])


@router.get("/health")
async def health_check():
    settings = get_settings()
    return {
        "status": "ok",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "database": {
            "mode": db_manager.mode,
            "detail": db_manager.connection_detail,
        },
        "ai_mode": "openai" if settings.openai_configured else "offline_rule_based",
        "monitoring_enabled": monitor_worker.enabled,
        "api_auth_enabled": bool((settings.API_ACCESS_KEY or "").strip()),
    }
