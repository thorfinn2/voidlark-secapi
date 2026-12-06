"""Inspection du certificat TLS présenté par un hôte."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request

from app.deps import get_optional_user, request_id_of
from app.schemas import TlsQuery, TlsResult
from app.security.auth import AuthUser
from app.services.history import record_scan
from app.services.tls_inspect import inspect_host

router = APIRouter(prefix="/v1/tls", tags=["TLS"])


@router.post("/inspect", response_model=TlsResult, summary="Inspecter un certificat TLS")
async def inspect(
    body: TlsQuery,
    request: Request,
    user: Annotated[AuthUser | None, Depends(get_optional_user)],
) -> TlsResult:
    payload = await inspect_host(body.host, body.port, request.app.state.settings)
    summary = {
        "subject": payload["subject"],
        "not_after": payload["not_after"],
        "expired": payload["expired"],
        "sha256_fingerprint": payload["sha256_fingerprint"],
    }
    payload["history_id"] = await record_scan(
        request.app.state.history,
        user,
        tool="tls",
        target=f"{payload['host']}:{payload['port']}",
        summary=summary,
        request_id=request_id_of(request),
    )
    return TlsResult.model_validate(payload)
