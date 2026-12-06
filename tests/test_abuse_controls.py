import asyncio
import threading
from contextlib import asynccontextmanager

import pytest
from httpx import ASGITransport, AsyncClient
from tests.conftest import make_settings, open_client

from app.errors import AppError
from app.main import create_app
from app.middleware import rate_key_ip
from app.security.concurrency import ScanGate

SUBNET = {"cidr": "10.0.0.0/8"}


def test_rate_key_groups_ipv6_by_64_and_keeps_ipv4() -> None:
    assert rate_key_ip("198.51.100.7") == "198.51.100.7"
    assert rate_key_ip("2001:db8:1:2::1") == rate_key_ip("2001:db8:1:2:ffff:ffff:ffff:ffff")
    assert rate_key_ip("2001:db8:1:2::1") != rate_key_ip("2001:db8:1:3::1")
    assert rate_key_ip("::ffff:198.51.100.7") == "198.51.100.7"
    assert rate_key_ip("pas-une-ip") == "pas-une-ip"


@pytest.mark.asyncio
async def test_ipv6_clients_share_one_bucket_per_64() -> None:
    settings = make_settings(rate_limit_public=1, trust_proxy=True)
    async with open_client(settings) as client:
        first = await client.post(
            "/v1/subnet/info", json=SUBNET, headers={"X-Forwarded-For": "2001:db8:1:2::1"}
        )
        same_64 = await client.post(
            "/v1/subnet/info", json=SUBNET, headers={"X-Forwarded-For": "2001:db8:1:2:aaaa::9"}
        )
        other_64 = await client.post(
            "/v1/subnet/info", json=SUBNET, headers={"X-Forwarded-For": "2001:db8:1:3::1"}
        )
    assert first.status_code == 200
    assert same_64.status_code == 429
    assert other_64.status_code == 200


class CountingVerifier:
    def __init__(self) -> None:
        self.calls = 0
        self.threads: list[int] = []

    def verify(self, token: str):
        self.calls += 1
        self.threads.append(threading.get_ident())
        raise AppError("invalid_token", "Jeton invalide.", 401)


@pytest.mark.asyncio
async def test_token_precheck_limits_before_any_verification() -> None:
    verifier = CountingVerifier()
    settings = make_settings(rate_limit_token_check=2)
    headers = {"Authorization": "Bearer " + "x" * 20}
    async with open_client(settings, auth=verifier) as client:
        responses = [
            await client.post("/v1/subnet/info", json=SUBNET, headers=headers) for _ in range(5)
        ]
    assert [r.status_code for r in responses[:2]] == [401, 401]
    assert responses[0].json()["error"]["code"] == "invalid_token"
    assert all(r.status_code == 429 for r in responses[2:])
    assert responses[2].json()["error"]["code"] == "rate_limited"
    assert responses[2].headers["retry-after"]
    # Une vérification par requête admise (le résultat est réutilisé par la dépendance),
    # aucune pour les requêtes refusées par la pré-limite.
    assert verifier.calls == 2


@pytest.mark.asyncio
async def test_token_verification_runs_off_the_event_loop() -> None:
    verifier = CountingVerifier()
    loop_thread = threading.get_ident()
    async with open_client(make_settings(), auth=verifier) as client:
        await client.post(
            "/v1/subnet/info", json=SUBNET, headers={"Authorization": "Bearer " + "y" * 20}
        )
    assert verifier.threads
    assert loop_thread not in verifier.threads


@pytest.mark.asyncio
async def test_anonymous_requests_skip_the_token_precheck() -> None:
    verifier = CountingVerifier()
    settings = make_settings(rate_limit_token_check=1)
    async with open_client(settings, auth=verifier) as client:
        responses = [await client.post("/v1/subnet/info", json=SUBNET) for _ in range(3)]
    assert [r.status_code for r in responses] == [200, 200, 200]
    assert verifier.calls == 0


def test_scan_gate_caps_total_and_per_client_and_cleans_up() -> None:
    gate = ScanGate(total=3, per_client=2)
    assert gate.try_acquire("a")
    assert gate.try_acquire("a")
    assert not gate.try_acquire("a")
    assert gate.try_acquire("b")
    assert not gate.try_acquire("c")
    assert gate.active == 3
    gate.release("a")
    assert gate.try_acquire("c")
    for client in ("a", "b", "c"):
        gate.release(client)
    gate.release("a")
    assert gate.active == 0
    assert gate._clients == {}
    gate.release("inconnu")
    assert gate.active == 0


@asynccontextmanager
async def raw_app(settings):
    application = create_app(settings)
    async with application.router.lifespan_context(application):
        transport = ASGITransport(app=application)
        async with AsyncClient(transport=transport, base_url="http://test") as http:
            yield application, http


@pytest.mark.asyncio
async def test_outbound_routes_refuse_instead_of_queueing(monkeypatch) -> None:
    started = asyncio.Event()
    release = asyncio.Event()

    async def slow_lookup(name, types, settings):
        started.set()
        await release.wait()
        return {"name": name, "status": "ok", "records": {}, "errors": {}}

    monkeypatch.setattr("app.routers.dns.lookup_name", slow_lookup)
    settings = make_settings(max_concurrent_scans=5, max_concurrent_scans_per_client=1)
    body = {"name": "example.com", "record_types": ["A"]}
    async with raw_app(settings) as (application, http):
        first = asyncio.create_task(http.post("/v1/dns/lookup", json=body))
        await asyncio.wait_for(started.wait(), timeout=5)
        assert application.state.scan_gate.active == 1
        refused = await http.post("/v1/dns/lookup", json=body)
        local = await http.post("/v1/subnet/info", json=SUBNET)
        release.set()
        done = await asyncio.wait_for(first, timeout=5)
        assert application.state.scan_gate.active == 0
    assert refused.status_code == 503
    assert refused.json()["error"]["code"] == "busy"
    assert refused.headers["retry-after"] == "1"
    assert local.status_code == 200
    assert done.status_code == 200


@pytest.mark.asyncio
async def test_global_cap_applies_across_clients_and_permit_is_released_on_error(
    monkeypatch,
) -> None:
    async def boom(name, types, settings):
        raise RuntimeError("panne")

    monkeypatch.setattr("app.routers.dns.lookup_name", boom)
    settings = make_settings(
        max_concurrent_scans=1, max_concurrent_scans_per_client=1, trust_proxy=True
    )
    body = {"name": "example.com", "record_types": ["A"]}
    async with raw_app(settings) as (application, http):
        assert application.state.scan_gate.try_acquire("autre-client")
        blocked = await http.post("/v1/dns/lookup", json=body)
        application.state.scan_gate.release("autre-client")
        failed = await http.post("/v1/dns/lookup", json=body)
        assert application.state.scan_gate.active == 0
        again = await http.post("/v1/dns/lookup", json=body)
    assert blocked.status_code == 503
    assert failed.status_code == 500
    assert again.status_code == 500


@pytest.mark.asyncio
async def test_docs_are_disabled_in_production_unless_requested() -> None:
    production = make_settings(environment="production")
    async with open_client(production) as client:
        docs = await client.get("/docs")
        redoc = await client.get("/redoc")
        schema = await client.get("/openapi.json")
    assert (docs.status_code, redoc.status_code, schema.status_code) == (404, 404, 404)
    assert production.docs_enabled is False

    explicit = make_settings(environment="production", enable_docs=True)
    async with open_client(explicit) as client:
        assert (await client.get("/docs")).status_code == 200
        assert (await client.get("/openapi.json")).status_code == 200

    assert make_settings(environment="development").docs_enabled is True
