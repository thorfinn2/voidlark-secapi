import base64
import hashlib
import hmac
import json
import time

import pytest
from tests.conftest import clerk_settings, clerk_verifier, issue_token, open_client

from app.db import MongoHistoryRepository, decode_cursor
from app.errors import AppError
from app.security.auth import TokenVerifier, UrlKeyStore
from app.security.rate_limit import MemoryRateLimiter


@pytest.mark.asyncio
async def test_history_requires_a_valid_clerk_jwt(clerk_keys) -> None:
    private, jwks = clerk_keys
    settings = clerk_settings()
    verifier = clerk_verifier(settings, jwks)
    async with open_client(settings, auth=verifier) as client:
        missing = await client.get("/v1/history")
        bad = await client.get("/v1/history", headers={"Authorization": "Basic abc"})
        expired = issue_token(private, exp=int(time.time()) - 120)
        expired_response = await client.get(
            "/v1/history", headers={"Authorization": f"Bearer {expired}"}
        )
        wrong_issuer = issue_token(private, iss="https://autre.example")
        issuer_response = await client.get(
            "/v1/history", headers={"Authorization": f"Bearer {wrong_issuer}"}
        )
        wrong_party = issue_token(private, azp="https://evil.example")
        party_response = await client.get(
            "/v1/history", headers={"Authorization": f"Bearer {wrong_party}"}
        )
        header = _unsigned_header()
        none_response = await client.get(
            "/v1/history", headers={"Authorization": f"Bearer {header}"}
        )
        confused = _hs256_confusion(private)
        confused_response = await client.get(
            "/v1/history", headers={"Authorization": f"Bearer {confused}"}
        )
        token = issue_token(private, sub="user_a")
        ok = await client.get("/v1/history", headers={"Authorization": f"Bearer {token}"})
    assert missing.status_code == 401
    assert missing.json()["error"]["code"] == "unauthenticated"
    assert bad.status_code == 401
    assert expired_response.json()["error"]["code"] == "token_expired"
    assert issuer_response.json()["error"]["code"] == "invalid_token"
    assert party_response.json()["error"]["code"] == "invalid_token"
    assert none_response.json()["error"]["code"] == "invalid_token"
    assert confused_response.json()["error"]["code"] == "invalid_token"
    assert ok.status_code == 200
    assert ok.json()["items"] == []


@pytest.mark.asyncio
async def test_scan_history_is_isolated_per_user(clerk_keys) -> None:
    private, jwks = clerk_keys
    settings = clerk_settings()
    verifier = clerk_verifier(settings, jwks)
    token_a = issue_token(private, sub="user_a")
    token_b = issue_token(private, sub="user_b")
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}
    async with open_client(settings, auth=verifier) as client:
        created = await client.post(
            "/v1/subnet/info", json={"cidr": "10.1.0.0/16"}, headers=headers_a
        )
        assert created.status_code == 200
        history_id = created.json()["history_id"]
        assert history_id
        listed = await client.get("/v1/history", headers=headers_a)
        assert [item["id"] for item in listed.json()["items"]] == [history_id]
        other = await client.get("/v1/history", headers=headers_b)
        assert other.json()["items"] == []
        hidden = await client.get(f"/v1/history/{history_id}", headers=headers_b)
        assert hidden.status_code == 404
        removed = await client.delete(f"/v1/history/{history_id}", headers=headers_b)
        assert removed.status_code == 404
        owned = await client.get(f"/v1/history/{history_id}", headers=headers_a)
        assert owned.status_code == 200
        assert owned.json()["tool"] == "subnet"
        deleted = await client.delete(f"/v1/history/{history_id}", headers=headers_a)
        assert deleted.status_code == 204
        gone = await client.get(f"/v1/history/{history_id}", headers=headers_a)
        assert gone.status_code == 404


@pytest.mark.asyncio
async def test_history_pagination(clerk_keys) -> None:
    private, jwks = clerk_keys
    settings = clerk_settings()
    verifier = clerk_verifier(settings, jwks)
    headers = {"Authorization": f"Bearer {issue_token(private)}"}
    async with open_client(settings, auth=verifier) as client:
        for prefix in (24, 25, 26):
            response = await client.post(
                "/v1/subnet/info", json={"cidr": f"10.2.0.0/{prefix}"}, headers=headers
            )
            assert response.status_code == 200
        first = await client.get("/v1/history", params={"limit": 2}, headers=headers)
        page = first.json()
        assert len(page["items"]) == 2
        assert page["next_cursor"]
        second = await client.get(
            "/v1/history", params={"limit": 2, "cursor": page["next_cursor"]}, headers=headers
        )
        rest = second.json()
        assert len(rest["items"]) == 1
        assert rest["next_cursor"] is None
        ids = [item["id"] for item in page["items"] + rest["items"]]
        assert len(ids) == len(set(ids))


@pytest.mark.asyncio
async def test_invalid_cursor_and_unconfigured_history(clerk_keys) -> None:
    async with open_client() as client:
        anonymous = await client.get("/v1/history")
    assert anonymous.status_code == 401
    private, jwks = clerk_keys
    settings = clerk_settings(environment="production")
    verifier = clerk_verifier(settings, jwks)
    async with open_client(
        settings,
        auth=verifier,
        history=None,
        limiter=MemoryRateLimiter(),
    ) as client:
        response = await client.get(
            "/v1/history",
            headers={"Authorization": f"Bearer {issue_token(private)}"},
        )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "history_not_configured"
    with pytest.raises(AppError) as caught:
        decode_cursor("%%%")
    assert caught.value.code == "invalid_cursor"


def test_mongo_queries_are_scoped_to_the_user() -> None:
    repository = MongoHistoryRepository.__new__(MongoHistoryRepository)
    assert repository._query("user_a", "dns", None) == {"user_id": "user_a", "tool": "dns"}


def test_jwks_outage_is_a_503() -> None:
    settings = clerk_settings()
    store = UrlKeyStore("https://clerk.example.invalid/.well-known/jwks.json", timeout=1)

    class Boom:
        def get_signing_key_from_jwt(self, token):
            raise OSError("reseau")

    store._client = Boom()
    verifier = TokenVerifier(settings, store)
    token = _b64({"alg": "RS256", "kid": "missing"}) + "." + _b64({"sub": "user_a"}) + ".sig"
    with pytest.raises(AppError) as caught:
        verifier.verify(token)
    assert caught.value.code == "auth_unavailable"


def _unsigned_header() -> str:
    def encode(data: dict) -> str:
        raw = json.dumps(data).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    return encode({"alg": "none", "typ": "JWT"}) + "." + encode({"sub": "user_a"}) + "."


def _hs256_confusion(private) -> str:
    public_pem = private.public_key().public_bytes(
        __import__("cryptography").hazmat.primitives.serialization.Encoding.PEM,
        __import__(
            "cryptography"
        ).hazmat.primitives.serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    header = _b64({"alg": "RS256", "typ": "JWT", "kid": "test-key"})
    payload = _b64(
        {
            "iss": "https://clerk.test",
            "sub": "user_a",
            "exp": int(time.time()) + 60,
            "iat": int(time.time()),
        }
    )
    signing = f"{header}.{payload}".encode()
    signature = hmac.new(public_pem, signing, hashlib.sha256).digest()
    return f"{header}.{payload}.{base64.urlsafe_b64encode(signature).rstrip(b'=').decode()}"


def _b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()
