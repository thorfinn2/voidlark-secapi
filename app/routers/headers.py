"""Audit des en-têtes HTTP de sécurité et note associée."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request

from app.deps import get_optional_user, request_id_of
from app.schemas import HeaderAudit, HeaderQuery
from app.security.auth import AuthUser
from app.services.headers_audit import audit_url
from app.services.history import record_scan

router = APIRouter(prefix="/v1/headers", tags=["En-têtes HTTP"])


@router.post("/audit", response_model=HeaderAudit, summary="Auditer les en-têtes de sécurité")
async def audit(
    body: HeaderQuery,
    request: Request,
    user: Annotated[AuthUser | None, Depends(get_optional_user)],
) -> HeaderAudit:
    payload = await audit_url(body.url, request.app.state.settings)
    summary = {
        "grade": payload["grade"],
        "score": payload["score"],
        "final_url": payload["final_url"],
    }
    payload["history_id"] = await record_scan(
        request.app.state.history,
        user,
        tool="headers",
        target=payload["final_url"],
        summary=summary,
        request_id=request_id_of(request),
    )
    return HeaderAudit.model_validate(payload)
