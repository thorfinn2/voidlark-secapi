"""Configuration exclusivement issue des variables d'environnement."""

from functools import lru_cache
from urllib.parse import urlsplit

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_EMPTY_TO_NONE = (
    "sentry_dsn",
    "sentry_environment",
    "redis_url",
    "mongodb_uri",
    "clerk_issuer",
    "clerk_jwks_url",
    "clerk_audience",
)


class Settings(BaseSettings):
    """Réglages runtime. Les secrets ne figurent pas dans `repr`."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    environment: str = "development"
    log_level: str = "INFO"
    log_format: str = "json"
    service_name: str = "voidlark-api"

    sentry_dsn: str | None = Field(default=None, repr=False)
    sentry_traces_sample_rate: float = Field(default=0.1, ge=0.0, le=1.0)
    sentry_environment: str | None = None

    redis_url: str | None = Field(default=None, repr=False)
    redis_ssl_cert_reqs: str = "required"

    mongodb_uri: str | None = Field(default=None, repr=False)
    mongodb_db: str = "voidlark"

    clerk_issuer: str | None = None
    clerk_jwks_url: str | None = None
    clerk_audience: str | None = None
    clerk_authorized_parties: str = ""

    rate_limit_public: int = Field(default=60, ge=1, le=10_000)
    rate_limit_scan: int = Field(default=20, ge=1, le=10_000)
    rate_limit_auth: int = Field(default=120, ge=1, le=10_000)
    rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)
    # Tentatives de jeton par client et par fenêtre, comptées avant toute vérification JWT.
    rate_limit_token_check: int = Field(default=240, ge=1, le=10_000)
    # Opérations sortantes simultanées (DNS, TLS, en-têtes), par processus.
    max_concurrent_scans: int = Field(default=20, ge=1, le=200)
    max_concurrent_scans_per_client: int = Field(default=4, ge=1, le=50)

    dns_resolvers: str = "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4"
    dns_timeout_seconds: float = Field(default=3.0, gt=0, le=15)
    http_connect_timeout_seconds: float = Field(default=5.0, gt=0, le=30)
    http_read_timeout_seconds: float = Field(default=5.0, gt=0, le=30)
    http_max_redirects: int = Field(default=3, ge=0, le=5)
    http_max_header_bytes: int = Field(default=16_384, ge=1024, le=65_536)
    max_body_bytes: int = Field(default=16_384, ge=1024, le=65_536)

    trust_proxy: bool = False
    cors_origins: str = ""
    # /docs, /redoc et /openapi.json sont coupés en production sauf demande explicite.
    enable_docs: bool = False

    @field_validator(*_EMPTY_TO_NONE, mode="before")
    @classmethod
    def _blank_is_none(cls, value: object) -> object:
        if isinstance(value, str):
            stripped = value.strip()
            return stripped or None
        return value

    @field_validator("environment")
    @classmethod
    def _environment(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in {"development", "test", "production"}:
            raise ValueError("ENVIRONMENT doit valoir development, test ou production")
        return normalized

    @field_validator("log_level")
    @classmethod
    def _log_level(cls, value: str) -> str:
        normalized = value.strip().upper()
        if normalized not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("LOG_LEVEL invalide")
        return normalized

    @field_validator("log_format")
    @classmethod
    def _log_format(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in {"json", "console"}:
            raise ValueError("LOG_FORMAT doit valoir json ou console")
        return normalized

    @field_validator("redis_ssl_cert_reqs")
    @classmethod
    def _redis_ssl(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in {"required", "none"}:
            raise ValueError("REDIS_SSL_CERT_REQS doit valoir required ou none")
        return normalized

    @field_validator("clerk_issuer", "clerk_jwks_url")
    @classmethod
    def _https_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parts = urlsplit(value)
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
            raise ValueError("les URL Clerk doivent être https, sans identifiants")
        return value.rstrip("/")

    @field_validator("mongodb_db", "service_name")
    @classmethod
    def _simple_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or len(cleaned) > 64:
            raise ValueError("nom invalide")
        return cleaned

    @property
    def authorized_parties(self) -> tuple[str, ...]:
        return tuple(
            part.strip() for part in self.clerk_authorized_parties.split(",") if part.strip()
        )

    @property
    def docs_enabled(self) -> bool:
        return self.environment != "production" or self.enable_docs

    @property
    def cors_origin_list(self) -> list[str]:
        return [part.strip() for part in self.cors_origins.split(",") if part.strip()]

    @property
    def resolved_sentry_environment(self) -> str:
        return self.sentry_environment or self.environment

    @property
    def jwks_url(self) -> str | None:
        if self.clerk_jwks_url:
            return self.clerk_jwks_url
        if self.clerk_issuer:
            return f"{self.clerk_issuer}/.well-known/jwks.json"
        return None


@lru_cache
def get_settings() -> Settings:
    return Settings()
