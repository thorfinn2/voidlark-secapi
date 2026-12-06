"""Vérification des JWT Clerk via JWKS (RS256 uniquement)."""

from dataclasses import dataclass

import jwt
from jwt import PyJWK, PyJWKClient, PyJWTError

from app.config import Settings
from app.errors import AppError
from app.logging_config import get_logger

logger = get_logger("auth")

_MAX_TOKEN_LENGTH = 8192


@dataclass(frozen=True)
class AuthUser:
    id: str
    session_id: str | None = None
    authorized_party: str | None = None


class StaticKeyStore:
    """Jeu de clés fixe, utilisé par les tests."""

    def __init__(self, jwks: dict) -> None:
        self._keys = {item["kid"]: PyJWK.from_dict(item).key for item in jwks["keys"]}

    def get_key(self, token: str):
        try:
            header = jwt.get_unverified_header(token)
        except PyJWTError as exc:
            raise AppError("invalid_token", "Jeton invalide.", 401) from exc
        key = self._keys.get(header.get("kid"))
        if key is None:
            raise AppError("invalid_token", "Jeton invalide.", 401)
        return key


class UrlKeyStore:
    """JWKS distante, mise en cache par PyJWT."""

    def __init__(self, url: str, timeout: float) -> None:
        self._client = PyJWKClient(url, cache_jwk_set=True, lifespan=600, timeout=timeout)

    def get_key(self, token: str):
        try:
            return self._client.get_signing_key_from_jwt(token).key
        except PyJWTError as exc:
            raise AppError("invalid_token", "Jeton invalide.", 401) from exc
        except (OSError, TimeoutError, ValueError) as exc:
            logger.warning("jwks indisponible", extra={"error_type": type(exc).__name__})
            raise AppError(
                "auth_unavailable", "Service d'authentification indisponible.", 503
            ) from exc


class TokenVerifier:
    def __init__(self, settings: Settings, keys: StaticKeyStore | UrlKeyStore) -> None:
        self._settings = settings
        self._keys = keys

    def verify(self, token: str) -> AuthUser:
        if (
            not isinstance(token, str)
            or not token
            or len(token) > _MAX_TOKEN_LENGTH
            or token.count(".") != 2
        ):
            raise AppError("invalid_token", "Jeton invalide.", 401)
        try:
            header = jwt.get_unverified_header(token)
        except PyJWTError as exc:
            raise AppError("invalid_token", "Jeton invalide.", 401) from exc
        if header.get("alg") != "RS256":
            raise AppError("invalid_token", "Algorithme non autorisé.", 401)
        options: dict[str, object] = {
            "require": ["exp", "iat", "iss", "sub"],
            "verify_aud": bool(self._settings.clerk_audience),
        }
        decode_kwargs: dict[str, object] = {}
        if self._settings.clerk_audience:
            decode_kwargs["audience"] = self._settings.clerk_audience
        try:
            payload = jwt.decode(
                token,
                self._keys.get_key(token),
                algorithms=["RS256"],
                issuer=self._settings.clerk_issuer,
                leeway=10,
                options=options,
                **decode_kwargs,
            )
        except jwt.ExpiredSignatureError as exc:
            raise AppError("token_expired", "Jeton expiré.", 401) from exc
        except PyJWTError as exc:
            raise AppError("invalid_token", "Jeton invalide.", 401) from exc
        subject = payload.get("sub")
        if not isinstance(subject, str) or not subject or len(subject) > 128:
            raise AppError("invalid_token", "Jeton invalide.", 401)
        party = payload.get("azp")
        parties = self._settings.authorized_parties
        if parties and (not isinstance(party, str) or party not in parties):
            raise AppError("invalid_token", "Partie autorisée refusée.", 401)
        session = payload.get("sid")
        return AuthUser(
            id=subject,
            session_id=session if isinstance(session, str) and len(session) <= 128 else None,
            authorized_party=party if isinstance(party, str) else None,
        )


def build_verifier(settings: Settings) -> TokenVerifier | None:
    if not settings.clerk_issuer or not settings.jwks_url:
        return None
    return TokenVerifier(
        settings,
        UrlKeyStore(settings.jwks_url, timeout=settings.http_connect_timeout_seconds),
    )
