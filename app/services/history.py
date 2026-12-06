"""Enregistre un résumé d'analyse pour l'utilisateur authentifié."""

import json
from typing import Any

import sentry_sdk
from pymongo.errors import PyMongoError

from app.db import TOOLS
from app.logging_config import get_logger
from app.security.auth import AuthUser

logger = get_logger("history")


def compact_summary(summary: dict[str, Any]) -> dict[str, Any]:
    encoded = json.dumps(summary, default=str, ensure_ascii=False)
    if len(encoded) <= 6000:
        return json.loads(encoded)
    return {"truncated": True}


async def record_scan(
    repository: object | None,
    user: AuthUser | None,
    *,
    tool: str,
    target: str,
    summary: dict[str, Any],
    request_id: str | None,
) -> str | None:
    if user is None or repository is None or tool not in TOOLS:
        return None
    try:
        return await repository.insert(  # type: ignore[attr-defined]
            user_id=user.id,
            tool=tool,
            target=target,
            summary=compact_summary(summary),
            request_id=request_id,
        )
    except PyMongoError as exc:
        logger.warning("historique non enregistré", extra={"error_type": type(exc).__name__})
        sentry_sdk.capture_exception(exc)
        return None
