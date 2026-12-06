import json
import logging

import pytest
from pymongo.errors import PyMongoError
from redis.exceptions import RedisError
from tests.conftest import make_settings, open_client

from app.config import Settings
from app.db import MongoHistoryRepository, build_history
from app.logging_config import JsonFormatter
from app.middleware import DOCS_CONTENT_SECURITY_POLICY
from app.security.auth import AuthUser, build_verifier
from app.security.rate_limit import MemoryRateLimiter, RedisRateLimiter, UnavailableRateLimiter
from app.sentry import init_sentry, is_eu_sentry_host
from app.services.history import record_scan


@pytest.mark.asyncio
async def test_memory_rate_limit_and_proxy_spoofing() -> None:
    limiter = MemoryRateLimiter()
    first = await limiter.hit("public:ip:10.0.0.1", 1, 60)
    second = await limiter.hit("public:ip:10.0.0.1", 1, 60)
    assert first.allowed is True
    assert second.allowed is False
    assert second.retry_after >= 1

    tight = make_settings(rate_limit_public=1, trust_proxy=False)
    async with open_client(tight) as client:
        ok = await client.post("/v1/subnet/info", json={"cidr": "10.0.0.0/8"})
        spoofed = await client.post(
            "/v1/subnet/info",
            json={"cidr": "10.0.0.0/8"},
            headers={"X-Forwarded-For": "203.0.113.9"},
        )
    assert ok.status_code == 200
    assert spoofed.status_code == 429
    assert spoofed.headers["retry-after"]
    assert spoofed.json()["error"]["code"] == "rate_limited"

    trusted = make_settings(rate_limit_public=1, trust_proxy=True)
    async with open_client(trusted) as client:
        first_ip = await client.post(
            "/v1/subnet/info",
            json={"cidr": "10.0.0.0/8"},
            headers={"X-Forwarded-For": "198.51.100.10, 203.0.113.5"},
        )
        same_ip = await client.post(
            "/v1/subnet/info",
            json={"cidr": "10.0.0.0/8"},
            headers={"X-Forwarded-For": "198.51.100.10, 203.0.113.5"},
        )
        other_ip = await client.post(
            "/v1/subnet/info",
            json={"cidr": "10.0.0.0/8"},
            headers={"X-Forwarded-For": "198.51.100.10, 203.0.113.9"},
        )
    assert first_ip.status_code == 200
    assert same_ip.status_code == 429
    assert other_ip.status_code == 200


@pytest.mark.asyncio
async def test_production_without_redis_fails_closed() -> None:
    async with open_client(make_settings(environment="production", redis_url=None)) as client:
        response = await client.post("/v1/subnet/info", json={"cidr": "10.0.0.0/8"})
        ready = await client.get("/ready")
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "rate_limit_unavailable"
    assert ready.status_code == 503
    assert ready.json()["checks"]["rate_limiter"] == "unavailable"


@pytest.mark.asyncio
async def test_redis_limiter_fail_closed() -> None:
    class FakeRedis:
        def __init__(self, result=None, error=None) -> None:
            self.result = result
            self.error = error

        async def eval(self, script, numkeys, *args):
            self.args = args
            if self.error:
                raise self.error
            return self.result

        async def aclose(self) -> None:
            return None

    allowed = RedisRateLimiter(FakeRedis([1, 4, 0]))
    decision = await allowed.hit("public:ip:1", 5, 60)
    assert decision.allowed is True
    assert decision.remaining == 4
    denied = RedisRateLimiter(FakeRedis([0, 5, 3]))
    blocked = await denied.hit("public:ip:1", 5, 60)
    assert blocked.allowed is False
    assert blocked.retry_after == 3
    down = RedisRateLimiter(FakeRedis(error=RedisError("down")))
    from app.errors import AppError

    with pytest.raises(AppError) as caught:
        await down.hit("public:ip:1", 5, 60)
    assert caught.value.code == "rate_limit_unavailable"


def test_settings_repr_hides_secrets_and_sentry_region() -> None:
    secret = "local-placeholder"
    settings = make_settings(
        redis_url="rediss://" + secret + "@example.invalid:6379/0",
        mongodb_uri="mongodb://example.invalid",
    )
    rendered = repr(settings)
    assert secret not in rendered
    assert "example.invalid" not in rendered
    assert is_eu_sentry_host("o1.ingest." + "de.sentry.io")
    assert not is_eu_sentry_host("o1.ingest." + "us.sentry.io")
    assert init_sentry(make_settings(sentry_dsn="https://example.invalid/1")) is False
    assert init_sentry(make_settings(sentry_dsn=None)) is False


def test_heroku_redis_relaxes_cert_checks_only_when_asked(monkeypatch) -> None:
    captured: dict = {}

    class FakeRedis:
        @classmethod
        def from_url(cls, url, **kwargs):
            captured["url"] = url
            captured["kwargs"] = kwargs
            return object()

    monkeypatch.setattr("app.security.rate_limit.Redis", FakeRedis)
    from app.security.rate_limit import build_rate_limiter

    limiter = build_rate_limiter(
        make_settings(
            environment="production",
            redis_url="rediss://example.invalid:6379/0",
            redis_ssl_cert_reqs="none",
        )
    )
    assert isinstance(limiter, RedisRateLimiter)
    assert captured["kwargs"]["ssl_cert_reqs"] == "none"
    assert captured["kwargs"]["ssl_check_hostname"] is False
    assert captured["kwargs"]["max_connections"] == 10

    captured.clear()
    build_rate_limiter(
        make_settings(
            environment="production",
            redis_url="rediss://example.invalid:6379/0",
            redis_ssl_cert_reqs="required",
        )
    )
    assert "ssl_cert_reqs" not in captured["kwargs"]


def test_backends_follow_configuration(monkeypatch) -> None:
    created = {}

    class FakeClient:
        def __init__(self, uri, **kwargs):
            created["uri"] = uri

        def __getitem__(self, name):
            return {"scans": object()}

        def close(self) -> None:
            created["closed"] = True

    monkeypatch.setattr("app.db.AsyncIOMotorClient", FakeClient)
    repository = build_history(
        make_settings(mongodb_uri="mongodb://db.example.invalid:27017/voidlark")
    )
    assert isinstance(repository, MongoHistoryRepository)
    assert created["uri"].startswith("mongodb://db.example.invalid")
    verifier = build_verifier(make_settings(clerk_issuer="https://clerk.example.invalid"))
    assert verifier is not None
    assert build_verifier(make_settings()) is None


@pytest.mark.asyncio
async def test_history_failure_does_not_fail_the_scan() -> None:
    class Boom:
        async def insert(self, **kwargs):
            raise PyMongoError("indisponible")

    result = await record_scan(
        Boom(),
        AuthUser(id="user_a"),
        tool="dns",
        target="example.com",
        summary={"status": "ok"},
        request_id="abc",
    )
    assert result is None


@pytest.mark.asyncio
async def test_json_logs_security_headers_and_openapi() -> None:
    settings = make_settings(log_level="INFO", trust_proxy=True, cors_origins="https://voidlark.me")
    records: list[str] = []

    class Collect(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(self.format(record))

    handler = Collect()
    handler.setFormatter(JsonFormatter(settings))
    async with open_client(settings) as client:
        logging.getLogger("voidlark").addHandler(handler)
        health = await client.get("/health")
        ready = await client.get("/ready")
        forwarded = await client.get("/health", headers={"X-Forwarded-Proto": "https"})
        authed = await client.post(
            "/v1/subnet/info",
            json={"cidr": "10.9.0.0/16"},
            headers={"Authorization": "Bearer " + ("a" * 20)},
        )
        docs = await client.get("/docs")
        schema = await client.get("/openapi.json")
        origin = await client.get("/health", headers={"Origin": "https://voidlark.me"})
        huge = await client.post(
            "/v1/subnet/info",
            content=b"{}",
            headers={"Content-Type": "application/json", "Content-Length": "999999"},
        )
    assert health.status_code == 200
    assert ready.status_code == 200
    assert ready.json()["checks"]["rate_limiter"] == "memory"
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"
    assert "strict-transport-security" not in health.headers
    assert "max-age=15552000" in forwarded.headers["strict-transport-security"]
    assert authed.status_code == 503
    assert docs.status_code == 200
    assert docs.headers["content-security-policy"] == DOCS_CONTENT_SECURITY_POLICY
    assert "default-src 'none'" in health.headers["content-security-policy"]
    document = schema.json()
    assert document["info"]["title"] == "Void Lark API"
    for path in (
        "/v1/subnet/info",
        "/v1/subnet/vlsm",
        "/v1/dns/lookup",
        "/v1/tls/inspect",
        "/v1/headers/audit",
        "/v1/history",
    ):
        assert path in document["paths"]
    assert "ClerkJWT" in document["components"]["securitySchemes"]
    assert "security" not in document["paths"]["/v1/subnet/info"]["post"]
    assert document["paths"]["/v1/history"]["get"]["security"] == [{"ClerkJWT": []}]
    assert origin.headers["access-control-allow-origin"] == "https://voidlark.me"
    assert huge.status_code == 413
    payload = json.loads(records[-1])
    assert payload["status"] == "info"
    assert payload["service"] == "voidlark-api"
    assert payload["ddsource"] == "python"
    assert "http.status_code" in payload
    assert all(("a" * 20) not in line for line in records)
    logging.getLogger("voidlark").removeHandler(handler)


def test_invalid_environment_is_rejected() -> None:
    with pytest.raises(ValueError):
        Settings(environment="staging")


@pytest.mark.asyncio
async def test_unavailable_limiter_reports_degraded() -> None:
    async with open_client(make_settings(), limiter=UnavailableRateLimiter()) as client:
        ready = await client.get("/ready")
    assert ready.status_code == 503
    assert ready.json()["status"] == "degraded"
