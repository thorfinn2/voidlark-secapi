"""Consultation DNS A, AAAA, MX, TXT et CAA."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request

from app.deps import get_optional_user, request_id_of
from app.errors import AppError
from app.schemas import DnsQuery, DnsResult
from app.security.auth import AuthUser
from app.services.dns_lookup import lookup_name
from app.services.history import record_scan

router = APIRouter(prefix="/v1/dns", tags=["DNS"])


@router.post("/lookup", response_model=DnsResult, summary="Résoudre des enregistrements DNS")
async def lookup(
    body: DnsQuery,
    request: Request,
    user: Annotated[AuthUser | None, Depends(get_optional_user)],
) -> DnsResult:
    payload = await lookup_name(body.name, list(body.record_types), request.app.state.settings)
    if payload["status"] == "timeout":
        raise AppError("dns_timeout", "Résolution DNS expirée.", 504)
    summary = {
        "status": payload["status"],
        "counts": {key: len(value) for key, value in payload["records"].items()},
    }
    payload["history_id"] = await record_scan(
        request.app.state.history,
        user,
        tool="dns",
        target=payload["name"],
        summary=summary,
        request_id=request_id_of(request),
    )
    return DnsResult.model_validate(payload)
