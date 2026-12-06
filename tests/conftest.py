import json
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient
from jwt.algorithms import RSAAlgorithm

from app.config import Settings
from app.main import create_app
from app.security.auth import StaticKeyStore, TokenVerifier


def make_settings(**overrides) -> Settings:
    values: dict = {
        "environment": "test",
        "log_level": "WARNING",
        "log_format": "json",
        "sentry_dsn": None,
        "redis_url": None,
        "mongodb_uri": None,
        "clerk_issuer": None,
        "clerk_jwks_url": None,
        "clerk_audience": None,
        "clerk_authorized_parties": "",
        "trust_proxy": False,
        "cors_origins": "",
        "rate_limit_public": 1000,
        "rate_limit_scan": 1000,
        "rate_limit_auth": 1000,
        "rate_limit_window_seconds": 60,
        "dns_resolvers": "1.1.1.1,8.8.8.8",
    }
    values.update(overrides)
    return Settings(**values)


@pytest.fixture
def settings() -> Settings:
    return make_settings()


@pytest.fixture
async def client(settings: Settings) -> AsyncIterator[AsyncClient]:
    async with open_client(settings) as http:
        yield http


@asynccontextmanager
async def open_client(settings: Settings | None = None, **overrides) -> AsyncIterator[AsyncClient]:
    application = create_app(settings or make_settings(), **overrides)
    async with application.router.lifespan_context(application):
        transport = ASGITransport(app=application)
        async with AsyncClient(transport=transport, base_url="http://test") as http:
            yield http


@pytest.fixture
def app_client() -> Callable:
    return open_client


@pytest.fixture
def clerk_keys() -> tuple[rsa.RSAPrivateKey, dict]:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(RSAAlgorithm.to_jwk(private.public_key()))
    public_jwk.update({"kid": "test-key", "alg": "RS256", "use": "sig"})
    return private, {"keys": [public_jwk]}


def issue_token(private: rsa.RSAPrivateKey, **claims) -> str:
    now = int(time.time())
    payload = {
        "iss": "https://clerk.test",
        "sub": "user_a",
        "azp": "https://voidlark.me",
        "iat": now,
        "nbf": now,
        "exp": now + 3600,
    }
    payload.update(claims)
    return jwt.encode(payload, private, algorithm="RS256", headers={"kid": "test-key"})


def clerk_settings(**overrides) -> Settings:
    values = {
        "clerk_issuer": "https://clerk.test",
        "clerk_authorized_parties": "https://voidlark.me",
    }
    values.update(overrides)
    return make_settings(**values)


def clerk_verifier(settings: Settings, jwks: dict) -> TokenVerifier:
    return TokenVerifier(settings, StaticKeyStore(jwks))
