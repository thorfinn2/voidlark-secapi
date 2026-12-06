"""Historique des analyses. MongoDB Atlas en production, mémoire sinon."""

import base64
import binascii
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from bson import ObjectId
from bson.errors import InvalidId
from motor.motor_asyncio import AsyncIOMotorClient
from pymongo.errors import PyMongoError

from app.config import Settings
from app.errors import AppError
from app.logging_config import get_logger

logger = get_logger("history")

TOOLS = frozenset({"dns", "tls", "headers", "subnet"})


def utcnow() -> datetime:
    now = datetime.now(UTC)
    return now.replace(microsecond=(now.microsecond // 1000) * 1000)


@dataclass
class ScanRecord:
    id: str
    user_id: str
    tool: str
    target: str
    summary: dict[str, Any]
    created_at: datetime
    request_id: str | None


def encode_cursor(record: ScanRecord) -> str:
    raw = f"{record.created_at.isoformat()}|{record.id}".encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(cursor: str) -> tuple[datetime, str]:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        translated = padded.encode("ascii").translate(bytes.maketrans(b"-_", b"+/"))
        raw = base64.b64decode(translated, validate=True)
        text = raw.decode("ascii")
        timestamp_text, separator, ident = text.partition("|")
        if separator != "|" or not ident or len(ident) > 64:
            raise ValueError
        timestamp = datetime.fromisoformat(timestamp_text)
        if timestamp.tzinfo is None:
            raise ValueError
        return timestamp, ident
    except (ValueError, UnicodeError, binascii.Error) as exc:
        raise AppError("invalid_cursor", "Curseur invalide.", 400) from exc


class MemoryHistoryRepository:
    def __init__(self) -> None:
        self._items: list[ScanRecord] = []

    async def insert(
        self,
        *,
        user_id: str,
        tool: str,
        target: str,
        summary: dict[str, Any],
        request_id: str | None,
    ) -> str:
        record = ScanRecord(
            id=uuid4().hex,
            user_id=user_id,
            tool=tool,
            target=target[:256],
            summary=summary,
            created_at=utcnow(),
            request_id=request_id,
        )
        self._items.append(record)
        return record.id

    async def list_for_user(
        self,
        user_id: str,
        *,
        tool: str | None,
        limit: int,
        cursor: str | None,
    ) -> tuple[list[ScanRecord], str | None]:
        items = [
            item
            for item in self._items
            if item.user_id == user_id and (tool is None or item.tool == tool)
        ]
        items.sort(key=lambda item: (item.created_at, item.id), reverse=True)
        if cursor:
            mark = decode_cursor(cursor)
            items = [item for item in items if (item.created_at, item.id) < mark]
        window = items[: limit + 1]
        has_more = len(window) > limit
        page = window[:limit]
        next_cursor = encode_cursor(page[-1]) if has_more and page else None
        return page, next_cursor

    async def get(self, user_id: str, record_id: str) -> ScanRecord | None:
        for item in self._items:
            if item.user_id == user_id and item.id == record_id:
                return item
        return None

    async def delete(self, user_id: str, record_id: str) -> bool:
        before = len(self._items)
        self._items = [
            item for item in self._items if not (item.user_id == user_id and item.id == record_id)
        ]
        return len(self._items) != before

    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


class MongoHistoryRepository:
    def __init__(self, client: AsyncIOMotorClient, database: str) -> None:
        self._client = client
        self._collection = client[database]["scans"]

    async def ensure_indexes(self) -> None:
        await self._collection.create_index([("user_id", 1), ("created_at", -1), ("_id", -1)])

    async def insert(
        self,
        *,
        user_id: str,
        tool: str,
        target: str,
        summary: dict[str, Any],
        request_id: str | None,
    ) -> str:
        document = {
            "user_id": user_id,
            "tool": tool,
            "target": target[:256],
            "summary": summary,
            "created_at": utcnow(),
            "request_id": request_id,
        }
        result = await self._collection.insert_one(document)
        return str(result.inserted_id)

    def _query(self, user_id: str, tool: str | None, cursor: str | None) -> dict[str, Any]:
        query: dict[str, Any] = {"user_id": user_id}
        if tool:
            query["tool"] = tool
        if cursor:
            timestamp, ident = decode_cursor(cursor)
            try:
                object_id = ObjectId(ident)
            except InvalidId as exc:
                raise AppError("invalid_cursor", "Curseur invalide.", 400) from exc
            query["$or"] = [
                {"created_at": {"$lt": timestamp}},
                {"created_at": timestamp, "_id": {"$lt": object_id}},
            ]
        return query

    def _to_record(self, document: dict[str, Any]) -> ScanRecord:
        created_at = document["created_at"]
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=UTC)
        return ScanRecord(
            id=str(document["_id"]),
            user_id=document["user_id"],
            tool=document["tool"],
            target=document["target"],
            summary=document.get("summary") or {},
            created_at=created_at,
            request_id=document.get("request_id"),
        )

    async def list_for_user(
        self,
        user_id: str,
        *,
        tool: str | None,
        limit: int,
        cursor: str | None,
    ) -> tuple[list[ScanRecord], str | None]:
        cursor_db = (
            self._collection.find(self._query(user_id, tool, cursor))
            .sort([("created_at", -1), ("_id", -1)])
            .limit(limit + 1)
        )
        documents = await cursor_db.to_list(length=limit + 1)
        has_more = len(documents) > limit
        page = [self._to_record(document) for document in documents[:limit]]
        next_cursor = encode_cursor(page[-1]) if has_more and page else None
        return page, next_cursor

    async def get(self, user_id: str, record_id: str) -> ScanRecord | None:
        try:
            object_id = ObjectId(record_id)
        except InvalidId:
            return None
        document = await self._collection.find_one({"_id": object_id, "user_id": user_id})
        if document is None:
            return None
        return self._to_record(document)

    async def delete(self, user_id: str, record_id: str) -> bool:
        try:
            object_id = ObjectId(record_id)
        except InvalidId:
            return False
        result = await self._collection.delete_one({"_id": object_id, "user_id": user_id})
        return result.deleted_count == 1

    async def ping(self) -> bool:
        try:
            await self._client.admin.command("ping")
        except PyMongoError as exc:
            logger.warning("mongo ping échoué", extra={"error_type": type(exc).__name__})
            return False
        return True

    async def aclose(self) -> None:
        self._client.close()


def build_history(settings: Settings) -> MemoryHistoryRepository | MongoHistoryRepository | None:
    if settings.mongodb_uri:
        client = AsyncIOMotorClient(
            settings.mongodb_uri,
            serverSelectionTimeoutMS=2000,
            tz_aware=True,
            tzinfo=UTC,
        )
        return MongoHistoryRepository(client, settings.mongodb_db)
    if settings.environment == "production":
        logger.error("MONGODB_URI absent : l'historique est désactivé")
        return None
    logger.info("historique en mémoire (développement)")
    return MemoryHistoryRepository()
