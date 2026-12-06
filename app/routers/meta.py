"""Racine, vivacité et disponibilité."""

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app import __version__
from app.db import MemoryHistoryRepository, MongoHistoryRepository

router = APIRouter(tags=["Santé"])


@router.get("/", summary="Présentation de l'API")
async def root() -> dict:
    return {
        "name": "Void Lark API",
        "version": __version__,
        "author": "Void Lark",
        "docs": "/docs",
        "health": "/health",
    }


@router.get("/health", summary="Vivacité du processus")
async def health() -> dict:
    return {"status": "ok"}


@router.get("/ready", summary="Disponibilité des dépendances")
async def ready(request: Request) -> JSONResponse:
    limiter_state = await request.app.state.limiter.health()
    history = request.app.state.history
    if history is None:
        history_state = "disabled"
    elif isinstance(history, MongoHistoryRepository):
        history_state = "ok" if await history.ping() else "error"
    elif isinstance(history, MemoryHistoryRepository):
        history_state = "memory"
    else:
        history_state = "unknown"
    degraded = limiter_state in {"error", "unavailable"} or history_state == "error"
    return JSONResponse(
        status_code=503 if degraded else 200,
        content={
            "status": "degraded" if degraded else "ok",
            "checks": {
                "rate_limiter": limiter_state,
                "history": history_state,
                "auth": "configured" if request.app.state.auth else "disabled",
            },
        },
    )
