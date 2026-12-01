import os
import sys
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Configure safe test environment before importing app
os.environ["MONGODB_ALLOW_IN_MEMORY_FALLBACK"] = "true"
os.environ["MONITOR_AUTO_START"] = "false"
os.environ["OPENAI_API_KEY"] = ""
os.environ["API_ACCESS_KEY"] = ""

from app.core.config import get_settings
from app.db.database import db_manager
from app.main import app


@pytest_asyncio.fixture()
async def test_client(tmp_path):
    get_settings.cache_clear()
    settings = get_settings()
    settings.REPORTS_DIR = str(tmp_path / "reports")
    await db_manager.connect(force_mock=True)
    # Clean collections before each test
    for col in ("events", "incidents", "reports", "monitor_state"):
        await db_manager.db[col].delete_many({})

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client

    await db_manager.close()
