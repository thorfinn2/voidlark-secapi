"""Application FastAPI Void Lark."""

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from pymongo.errors import PyMongoError

from app import __version__
from app.config import Settings, get_settings
from app.db import MongoHistoryRepository, build_history
from app.errors import AppError
from app.logging_config import configure_logging, get_logger
from app.middleware import install_middleware
from app.responses import error_response
from app.routers import dns, headers, history, meta, subnet, tls
from app.security.auth import build_verifier
from app.security.concurrency import ScanGate
from app.security.rate_limit import build_rate_limiter
from app.sentry import init_sentry

logger = get_logger("app")

DESCRIPTION = """
API d'outils réseau et de contrôles passifs, prévue pour `api.voidlark.me`.

Les calculs de sous-réseaux restent locaux. Les consultations DNS, TLS et
HTTP ne s'ouvrent que vers des adresses publiques, après résolution, avec
un délai borné et un nombre de redirections limité. L'historique exige un
JWT Clerk. Les autres routes sont publiques et limitées en débit.
""".strip()

TAGS = [
    {"name": "Santé", "description": "Vivacité du processus et état des dépendances."},
    {"name": "Sous-réseaux", "description": "Information CIDR et découpage VLSM."},
    {"name": "DNS", "description": "Enregistrements A, AAAA, MX, TXT et CAA."},
    {"name": "TLS", "description": "Certificat feuille et paramètres négociés."},
    {"name": "En-têtes HTTP", "description": "Audit des en-têtes de sécurité et note."},
    {"name": "Historique", "description": "Analyses enregistrées pour l'utilisateur authentifié."},
]


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings: Settings = app.state.settings
    configure_logging(settings)
    sentry_enabled = init_sentry(settings)
    overrides: dict = app.state.overrides
    app.state.limiter = (
        overrides["limiter"] if "limiter" in overrides else build_rate_limiter(settings)
    )
    app.state.history = overrides["history"] if "history" in overrides else build_history(settings)
    app.state.auth = overrides["auth"] if "auth" in overrides else build_verifier(settings)
    history_repo = app.state.history
    if isinstance(history_repo, MongoHistoryRepository):
        try:
            await history_repo.ensure_indexes()
        except PyMongoError as exc:
            logger.warning("index MongoDB impossible", extra={"error_type": type(exc).__name__})
    logger.info(
        "configuration chargée",
        extra={
            "environment": settings.environment,
            "rate_limiter": type(app.state.limiter).__name__,
            "history": type(history_repo).__name__ if history_repo else "disabled",
            "auth": "clerk" if app.state.auth else "disabled",
            "sentry": "enabled" if sentry_enabled else "disabled",
            "version": __version__,
        },
    )
    try:
        yield
    finally:
        await app.state.limiter.aclose()
        if app.state.history is not None:
            await app.state.history.aclose()


def create_app(settings: Settings | None = None, **overrides: object) -> FastAPI:
    settings = settings or get_settings()
    app = FastAPI(
        title="Void Lark API",
        version=__version__,
        summary="Calcul de sous-réseaux, DNS, inspection TLS et audit des en-têtes HTTP.",
        description=DESCRIPTION,
        contact={"name": "Void Lark", "url": "https://voidlark.me"},
        license_info={"name": "MIT", "identifier": "MIT"},
        openapi_tags=TAGS,
        servers=[{"url": "https://api.voidlark.me", "description": "Production"}],
        lifespan=lifespan,
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url="/redoc" if settings.docs_enabled else None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
    )
    app.state.settings = settings
    app.state.scan_gate = ScanGate(
        settings.max_concurrent_scans, settings.max_concurrent_scans_per_client
    )
    app.state.overrides = overrides
    app.state.limiter = None
    app.state.history = None
    app.state.auth = None

    @app.exception_handler(AppError)
    async def handle_app_error(request: Request, exc: AppError):
        return error_response(
            exc.code,
            exc.message,
            exc.status_code,
            getattr(request.state, "request_id", None),
            exc.details,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation(request: Request, exc: RequestValidationError):
        errors = [
            {
                "loc": [str(part) for part in item.get("loc", ())],
                "msg": item.get("msg", ""),
                "type": item.get("type", ""),
            }
            for item in exc.errors()[:20]
        ]
        return error_response(
            "validation_error",
            "Requête invalide.",
            422,
            getattr(request.state, "request_id", None),
            {"errors": errors},
        )

    install_middleware(app)
    app.include_router(meta.router)
    app.include_router(subnet.router)
    app.include_router(dns.router)
    app.include_router(tls.router)
    app.include_router(headers.router)
    app.include_router(history.router)
    return app


app = create_app()
