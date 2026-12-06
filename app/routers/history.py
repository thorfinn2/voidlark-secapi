"""Historique des analyses de l'utilisateur authentifié."""

import re
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response

from app.deps import get_required_user
from app.errors import AppError
from app.schemas import HistoryItem, HistoryPage, ToolName
from app.security.auth import AuthUser

router = APIRouter(prefix="/v1/history", tags=["Historique"])
_ID = re.compile(r"^[a-fA-F0-9]{8,64}$")


def _repository(request: Request):
    repository = request.app.state.history
    if repository is None:
        raise AppError("history_not_configured", "Historique non configuré.", 503)
    return repository


def _item(record) -> HistoryItem:
    return HistoryItem(
        id=record.id,
        tool=record.tool,
        target=record.target,
        summary=record.summary,
        created_at=record.created_at,
        request_id=record.request_id,
    )


@router.get("", response_model=HistoryPage, summary="Lister ses analyses")
async def list_history(
    request: Request,
    user: Annotated[AuthUser, Depends(get_required_user)],
    tool: Annotated[ToolName | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> HistoryPage:
    repository = _repository(request)
    records, next_cursor = await repository.list_for_user(
        user.id, tool=tool, limit=limit, cursor=cursor
    )
    return HistoryPage(items=[_item(record) for record in records], next_cursor=next_cursor)


@router.get("/{record_id}", response_model=HistoryItem, summary="Lire une analyse")
async def get_history(
    record_id: str,
    request: Request,
    user: Annotated[AuthUser, Depends(get_required_user)],
) -> HistoryItem:
    if _ID.fullmatch(record_id) is None:
        raise AppError("not_found", "Analyse introuvable.", 404)
    record = await _repository(request).get(user.id, record_id)
    if record is None:
        raise AppError("not_found", "Analyse introuvable.", 404)
    return _item(record)


@router.delete("/{record_id}", status_code=204, summary="Supprimer une analyse")
async def delete_history(
    record_id: str,
    request: Request,
    user: Annotated[AuthUser, Depends(get_required_user)],
) -> Response:
    if _ID.fullmatch(record_id) is None:
        raise AppError("not_found", "Analyse introuvable.", 404)
    deleted = await _repository(request).delete(user.id, record_id)
    if not deleted:
        raise AppError("not_found", "Analyse introuvable.", 404)
    return Response(status_code=204)
