"""Dépendances FastAPI : utilisateur facultatif ou obligatoire."""

from typing import Annotated

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.concurrency import run_in_threadpool

from app.errors import AppError
from app.security.auth import AuthUser

clerk_scheme = HTTPBearer(
    auto_error=False,
    scheme_name="ClerkJWT",
    description="JWT de session Clerk, signé en RS256 et vérifié via la JWKS de l'instance.",
)


def _raw_bearer(request: Request) -> str | None:
    header = request.headers.get("authorization")
    if header is None:
        return None
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        raise AppError("invalid_token", "En-tête Authorization mal formé.", 401)
    return value.strip()


async def _verify(request: Request, token: str) -> AuthUser:
    verifier = request.app.state.auth
    if verifier is None:
        raise AppError("auth_not_configured", "Authentification non configurée.", 503)
    # Le middleware a déjà vérifié ce jeton : on réutilise son résultat, succès ou échec.
    cached = getattr(request.state, "verified", None)
    if cached is not None and cached[0] == token:
        if isinstance(cached[1], AppError):
            raise cached[1]
        return cached[1]
    # PyJWKClient est synchrone et peut ouvrir une connexion : hors de la boucle d'événements.
    return await run_in_threadpool(verifier.verify, token)


async def get_optional_user(request: Request) -> AuthUser | None:
    """Aucun jeton : anonyme. Un jeton présent doit être valide."""
    token = _raw_bearer(request)
    if token is None:
        return None
    return await _verify(request, token)


async def get_required_user(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(clerk_scheme)],
) -> AuthUser:
    header = request.headers.get("authorization")
    if credentials is None or not credentials.credentials:
        if header:
            raise AppError("invalid_token", "En-tête Authorization mal formé.", 401)
        raise AppError("unauthenticated", "Jeton Bearer requis.", 401)
    return await _verify(request, credentials.credentials)


def request_id_of(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)
