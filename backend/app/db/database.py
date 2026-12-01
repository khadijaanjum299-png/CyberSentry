import logging
from typing import Optional

from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from mongomock_motor import AsyncMongoMockClient as MockAsyncIOMotorClient

from app.core.config import get_settings

logger = logging.getLogger("cybersentry.db")


class DatabaseManager:
    """Manages MongoDB connectivity with optional in-memory Mongo-compatible fallback."""

    def __init__(self) -> None:
        self.client: Optional[AsyncIOMotorClient] = None
        self.db: Optional[AsyncIOMotorDatabase] = None
        self.mode: str = "disconnected"
        self.connection_detail: str = ""

    async def connect(self, force_mock: bool = False) -> None:
        settings = get_settings()

        if not force_mock:
            try:
                client = AsyncIOMotorClient(
                    settings.MONGODB_URI,
                    serverSelectionTimeoutMS=2500,
                    connectTimeoutMS=2500,
                )
                await client.admin.command("ping")
                self.client = client
                self.db = client[settings.MONGODB_DB_NAME]
                self.mode = "mongodb"
                self.connection_detail = f"Connected to MongoDB ({settings.MONGODB_DB_NAME})"
                logger.info(self.connection_detail)
                await self.ensure_indexes()
                return
            except Exception as exc:
                logger.warning("MongoDB connection failed (%s): %s", settings.MONGODB_URI, exc)
                if not settings.MONGODB_ALLOW_IN_MEMORY_FALLBACK:
                    raise

        # MongoDB-compatible in-memory fallback (uses mongomock-motor)
        mock_client = MockAsyncIOMotorClient()
        self.client = mock_client  # type: ignore[assignment]
        self.db = mock_client[settings.MONGODB_DB_NAME]  # type: ignore[assignment]
        self.mode = "in_memory_fallback"
        self.connection_detail = (
            "MongoDB server not detected locally; running in-memory MongoDB-compatible fallback mode."
        )
        logger.warning(self.connection_detail)
        await self.ensure_indexes()

    async def ensure_indexes(self) -> None:
        if self.db is None:
            return
        # Events indexes (event_uid unique prevents duplicate log ingestion)
        await self.db.events.create_index("event_uid", unique=True)
        await self.db.events.create_index([("timestamp", -1)])
        await self.db.events.create_index("source_ip")
        await self.db.events.create_index("processed")

        # Incidents indexes (dedup_key unique prevents duplicate incident creation)
        await self.db.incidents.create_index("incident_id", unique=True)
        await self.db.incidents.create_index("dedup_key", unique=True)
        await self.db.incidents.create_index([("detected_at", -1)])
        await self.db.incidents.create_index("severity")
        await self.db.incidents.create_index("status")

        # Reports indexes
        await self.db.reports.create_index("report_id", unique=True)
        await self.db.reports.create_index("incident_id")
        await self.db.reports.create_index([("generated_at", -1)])

    async def close(self) -> None:
        if self.client is not None:
            close_fn = getattr(self.client, "close", None)
            if callable(close_fn):
                close_fn()
        self.client = None
        self.db = None
        self.mode = "disconnected"


db_manager = DatabaseManager()


def get_db() -> AsyncIOMotorDatabase:
    if db_manager.db is None:
        raise RuntimeError("Database is not initialized.")
    return db_manager.db
