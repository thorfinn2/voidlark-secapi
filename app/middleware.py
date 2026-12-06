"""Identifiant de requête, limite de débit, en-têtes de sécurité et journal d'accès."""

import ipaddress
import re
import time
from uuid import uuid4

import sentry_sdk
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from starlette.concurrency import run_in_threadpool

from app.errors import AppError
from app.logging_config import get_logger
from app.responses import error_response

logger = get_logger("access")

_REQUEST_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
_EXEMPT = {"/health", "/ready", "/docs", "/redoc", "/openapi.json", "/favicon.ico"}
_SCAN_PREFIXES = ("/v1/dns", "/v1/tls", "/v1/headers")

_API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
DOCS_CONTENT_SECURITY_POLICY = (
    "default-src 'none'; "
    "script-src 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'unsafe-inline' https://cdn.jsdelivr.net; "
    "img-src data: https://cdn.jsdelivr.net; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'"
)


def client_ip(request: Request, trust_proxy: bool) -> str:
    """Dernière adresse de X-Forwarded-For lorsque le proxy Heroku est de confiance."""
    if trust_proxy:
        forwarded = request.headers.get("x-forwarded-for", "")
        parts = [part.strip().strip("[]") for part in forwarded.split(",") if part.strip()]
        if parts:
            candidate = parts[-1]
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                candidate = ""
            if candidate:
                return candidate
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def rate_key_ip(ip: str) -> str:
    """Clé de limitation d'une adresse : une IPv6 est regroupée par /64.

    Un client IPv6 dispose d'au moins un /64 : sans regroupement, il change d'adresse à chaque
    requête et contourne le limiteur. Les journaux gardent l'adresse complète.
    """
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network(f"{address}/64", strict=False))
    return ip


def _request_id(request: Request) -> str:
    incoming = request.headers.get("x-request-id", "")
    if _REQUEST_ID.fullmatch(incoming):
        return incoming
    return uuid4().hex


def _peek_bearer(request: Request) -> str | None:
    header = request.headers.get("authorization")
    if not header:
        return None
    scheme, _, value = header.partition(" ")
    if scheme.lower() == "bearer" and value.strip():
        return value.strip()
    return None


async def _identity(request: Request, ip_key: str) -> tuple[str, bool]:
    token = _peek_bearer(request)
    verifier = request.app.state.auth
    if token and verifier is not None:
        try:
            # PyJWKClient est synchrone et peut ouvrir une connexion : hors de la boucle.
            user = await run_in_threadpool(verifier.verify, token)
        except AppError as exc:
            request.state.verified = (token, exc)
            return f"ip:{ip_key}", False
        request.state.verified = (token, user)
        return f"user:{user.id}", True
    return f"ip:{ip_key}", False


def _rate_limited(decision, rid: str):
    response = error_response(
        "rate_limited",
        "Trop de requêtes.",
        429,
        rid,
        {"retry_after": decision.retry_after},
    )
    response.headers["Retry-After"] = str(decision.retry_after)
    return response


def _limit_for(path: str, authenticated: bool, settings) -> tuple[str, int]:
    if path.startswith("/v1/history"):
        limit = settings.rate_limit_auth if authenticated else settings.rate_limit_public
        return "history", limit
    if path.startswith(_SCAN_PREFIXES):
        limit = settings.rate_limit_auth if authenticated else settings.rate_limit_scan
        return "scan", limit
    limit = settings.rate_limit_auth if authenticated else settings.rate_limit_public
    return "public", limit


def _apply_security_headers(response, request: Request) -> None:
    settings = request.app.state.settings
    path = request.url.path
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "interest-cohort=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        DOCS_CONTENT_SECURITY_POLICY if path in {"/docs", "/redoc"} else _API_CSP
    )
    if settings.trust_proxy and request.headers.get("x-forwarded-proto", "").lower() == "https":
        response.headers["Strict-Transport-Security"] = "max-age=15552000; includeSubDomains"


def install_middleware(app: FastAPI) -> None:
    @app.middleware("http")
    async def guard(request: Request, call_next):
        started = time.perf_counter()
        rid = _request_id(request)
        request.state.request_id = rid
        path = request.url.path
        decision = None
        settings = request.app.state.settings

        if request.method in {"POST", "PUT", "PATCH"}:
            length = request.headers.get("content-length")
            if length is None:
                response = error_response("length_required", "Content-Length est requis.", 411, rid)
                return _finish(request, response, rid, None, started)
            try:
                size = int(length)
            except ValueError:
                response = error_response("validation_error", "Content-Length invalide.", 400, rid)
                return _finish(request, response, rid, None, started)
            if size > settings.max_body_bytes:
                response = error_response(
                    "payload_too_large", "Corps de requête trop volumineux.", 413, rid
                )
                return _finish(request, response, rid, None, started)

        gate_client: str | None = None
        if path not in _EXEMPT and not path.startswith("/docs"):
            ip_key = rate_key_ip(client_ip(request, settings.trust_proxy))
            limiter = request.app.state.limiter
            try:
                if _peek_bearer(request) and request.app.state.auth is not None:
                    # Pré-limite par client, avant toute vérification de jeton : un flot de
                    # jetons invalides ne doit pas coûter un accès JWKS chacun.
                    pre = await limiter.hit(
                        f"tokencheck:{ip_key}",
                        settings.rate_limit_token_check,
                        settings.rate_limit_window_seconds,
                    )
                    if not pre.allowed:
                        return _finish(request, _rate_limited(pre, rid), rid, pre, started)
                identity, authenticated = await _identity(request, ip_key)
                bucket, limit = _limit_for(path, authenticated, settings)
                decision = await limiter.hit(
                    f"{bucket}:{identity}",
                    limit,
                    settings.rate_limit_window_seconds,
                )
            except AppError as exc:
                response = error_response(exc.code, exc.message, exc.status_code, rid, exc.details)
                return _finish(request, response, rid, None, started)
            if not decision.allowed:
                return _finish(request, _rate_limited(decision, rid), rid, decision, started)
            if path.startswith(_SCAN_PREFIXES):
                # Plafond de concurrence des opérations sortantes : refus immédiat, sans file.
                if not request.app.state.scan_gate.try_acquire(identity):
                    response = error_response(
                        "busy",
                        "Service occupé, réessayez dans un instant.",
                        503,
                        rid,
                        {"retry_after": 1},
                    )
                    response.headers["Retry-After"] = "1"
                    return _finish(request, response, rid, decision, started)
                gate_client = identity

        try:
            response = await call_next(request)
        except AppError as exc:
            response = error_response(exc.code, exc.message, exc.status_code, rid, exc.details)
        except Exception as exc:
            logger.exception("erreur interne", extra={"request_id": rid})
            sentry_sdk.capture_exception(exc)
            response = error_response("internal_error", "Erreur interne.", 500, rid)
        finally:
            if gate_client is not None:
                request.app.state.scan_gate.release(gate_client)
        return _finish(request, response, rid, decision, started)

    origins = app.state.settings.cors_origin_list
    if origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
            allow_credentials=False,
            max_age=600,
        )


def _finish(request, response, request_id: str, decision, started: float):
    response.headers["X-Request-ID"] = request_id
    _apply_security_headers(response, request)
    if decision is not None:
        response.headers["X-RateLimit-Limit"] = str(decision.limit)
        response.headers["X-RateLimit-Remaining"] = str(decision.remaining)
    duration_ms = round((time.perf_counter() - started) * 1000, 2)
    payload = {
        "request_id": request_id,
        "http.method": request.method,
        "http.status_code": response.status_code,
        "http.url_details.path": request.url.path,
        "network.client.ip": client_ip(request, request.app.state.settings.trust_proxy),
        "duration_ms": duration_ms,
    }
    if request.url.path in {"/health", "/ready"}:
        logger.debug("requête terminée", extra=payload)
    else:
        logger.info("requête terminée", extra=payload)
    return response
