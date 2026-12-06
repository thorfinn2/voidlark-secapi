import ipaddress
import socket

import pytest
from tests.fakes import FakeReader, FakeWriter

from app.errors import AppError
from app.security import safe_http, ssrf

BLOCKED = [
    "0.0.0.0",
    "127.0.0.1",
    "10.1.2.3",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.1",
    "169.254.169.254",
    "169.254.170.2",
    "100.64.0.1",
    "100.100.100.200",
    "192.0.0.192",
    "168.63.129.16",
    "192.0.2.1",
    "198.51.100.10",
    "203.0.113.5",
    "198.18.0.1",
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "fe80::1",
    "fc00::1",
    "fd00:ec2::254",
    "ff02::1",
    "2001:db8::1",
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "::ffff:10.0.0.1",
    "2002:7f00:1::",
    "64:ff9b::7f00:1",
    "2001::1",
]

ALLOWED = [
    "1.1.1.1",
    "8.8.8.8",
    "9.9.9.9",
    "93.184.216.34",
    "11.0.0.1",
    "172.15.5.5",
    "2606:4700:4700::1111",
    "2001:4860:4860::8888",
    "::ffff:1.1.1.1",
]


@pytest.mark.parametrize("address", BLOCKED)
def test_blocked_ranges(address: str) -> None:
    assert ssrf.is_blocked_ip(ipaddress.ip_address(address))


@pytest.mark.parametrize("address", ALLOWED)
def test_public_addresses_pass(address: str) -> None:
    assert not ssrf.is_blocked_ip(ipaddress.ip_address(address))


@pytest.mark.parametrize(
    ("url", "code"),
    [
        ("http://127.0.0.1/", "ssrf_blocked"),
        ("http://[::1]/", "ssrf_blocked"),
        ("http://[::ffff:169.254.169.254]/", "ssrf_blocked"),
        ("http://169.254.169.254/latest/meta-data", "ssrf_blocked"),
        ("http://localhost/", "ssrf_blocked"),
        ("http://metadata.google.internal/", "ssrf_blocked"),
        ("http://printer.local/", "ssrf_blocked"),
        ("http://db.internal/", "ssrf_blocked"),
        ("http://2130706433/", "invalid_target"),
        ("http://127.1/", "invalid_target"),
        ("http://0177.0.0.1/", "invalid_target"),
        ("http://0x7f000001/", "invalid_target"),
        ("http://example.com:22/", "port_not_allowed"),
        ("https://example.com:8443/", "port_not_allowed"),
        ("ftp://example.com/", "invalid_target"),
        ("http://user:secret@example.com/", "invalid_target"),
        ("http://example.com%0d%0a.evil/", "invalid_target"),
        ("file:///etc/passwd", "invalid_target"),
        ("http://foo/", "invalid_target"),
    ],
)
def test_url_validation_rejects_dangerous_targets(url: str, code: str) -> None:
    with pytest.raises(AppError) as caught:
        ssrf.validate_http_url(url)
    assert caught.value.code == code


def test_idna_is_normalized() -> None:
    target = ssrf.validate_http_url("https://münchen.de/pfad")
    assert target.host == "xn--mnchen-3ya.de"
    assert target.path == "/pfad"
    assert target.port == 443


def test_tls_port_allowlist() -> None:
    host, port = ssrf.validate_tls_target("example.com", 8443)
    assert host == "example.com"
    assert port == 8443
    with pytest.raises(AppError) as caught:
        ssrf.validate_tls_target("example.com", 80)
    assert caught.value.code == "port_not_allowed"


@pytest.mark.asyncio
async def test_lookup_uses_getaddrinfo_results(monkeypatch) -> None:
    def fake_getaddrinfo(host, port, *args, **kwargs):
        assert host == "example.com"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    addresses = await ssrf.lookup_ips("example.com", 80, 1)
    assert addresses == [ipaddress.ip_address("93.184.216.34")]


@pytest.mark.asyncio
async def test_resolution_containing_a_private_address_is_refused(monkeypatch) -> None:
    calls = []

    async def lookup(host, port, timeout_seconds):
        return [ipaddress.ip_address("1.1.1.1"), ipaddress.ip_address("10.0.0.8")]

    async def connect(*args, **kwargs):
        calls.append(args)
        raise AssertionError("connexion tentée")

    monkeypatch.setattr(ssrf, "lookup_ips", lookup)
    monkeypatch.setattr(safe_http.asyncio, "open_connection", connect)
    with pytest.raises(AppError) as caught:
        await ssrf.resolve_public_ips("example.com", 80, 1)
    assert caught.value.code == "ssrf_blocked"
    assert calls == []


@pytest.mark.asyncio
async def test_connection_is_pinned_to_the_resolved_address(monkeypatch) -> None:
    from tests.conftest import make_settings

    seen = []

    async def lookup(host, port, timeout_seconds):
        assert host == "example.com"
        return [ipaddress.ip_address("93.184.216.34")]

    async def connect(host, port, **kwargs):
        seen.append((host, port, kwargs.get("server_hostname")))
        writer = FakeWriter()
        body = b"HTTP/1.1 200 OK\r\nX-Content-Type-Options: nosniff\r\n\r\n"
        return FakeReader(body), writer

    monkeypatch.setattr(ssrf, "lookup_ips", lookup)
    monkeypatch.setattr(safe_http.asyncio, "open_connection", connect)
    result = await safe_http.safe_get("http://example.com/chemin?x=1", make_settings())
    assert seen == [("93.184.216.34", 80, None)]
    assert result.resolved_address == "93.184.216.34"
    assert result.status == 200


@pytest.mark.asyncio
async def test_redirect_to_metadata_is_not_followed(monkeypatch) -> None:
    from tests.conftest import make_settings

    connections = []

    async def lookup(host, port, timeout_seconds):
        return [ipaddress.ip_address("93.184.216.34")]

    async def connect(host, port, **kwargs):
        connections.append(host)
        body = b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/\r\n\r\n"
        return FakeReader(body), FakeWriter()

    monkeypatch.setattr(ssrf, "lookup_ips", lookup)
    monkeypatch.setattr(safe_http.asyncio, "open_connection", connect)
    with pytest.raises(AppError) as caught:
        await safe_http.safe_get("http://example.com/", make_settings())
    assert caught.value.code == "ssrf_blocked"
    assert connections == ["93.184.216.34"]


@pytest.mark.asyncio
async def test_redirect_to_a_name_that_resolves_privately_is_blocked(monkeypatch) -> None:
    from tests.conftest import make_settings

    async def lookup(host, port, timeout_seconds):
        if host == "rebind.example.net":
            return [ipaddress.ip_address("10.1.2.3")]
        return [ipaddress.ip_address("93.184.216.34")]

    async def connect(host, port, **kwargs):
        body = b"HTTP/1.1 302 Found\r\nLocation: http://rebind.example.net/\r\n\r\n"
        return FakeReader(body), FakeWriter()

    monkeypatch.setattr(ssrf, "lookup_ips", lookup)
    monkeypatch.setattr(safe_http.asyncio, "open_connection", connect)
    with pytest.raises(AppError) as caught:
        await safe_http.safe_get("http://example.com/", make_settings())
    assert caught.value.code == "ssrf_blocked"


@pytest.mark.asyncio
async def test_redirect_limit(monkeypatch) -> None:
    from tests.conftest import make_settings

    calls = {"n": 0}

    async def lookup(host, port, timeout_seconds):
        return [ipaddress.ip_address("93.184.216.34")]

    async def connect(host, port, **kwargs):
        calls["n"] += 1
        body = b"HTTP/1.1 302 Found\r\nLocation: http://example.com/next\r\n\r\n"
        return FakeReader(body), FakeWriter()

    monkeypatch.setattr(ssrf, "lookup_ips", lookup)
    monkeypatch.setattr(safe_http.asyncio, "open_connection", connect)
    settings = make_settings(http_max_redirects=1)
    with pytest.raises(AppError) as caught:
        await safe_http.safe_get("http://example.com/", settings)
    assert caught.value.code == "too_many_redirects"
    assert calls["n"] == 2


@pytest.mark.asyncio
async def test_https_sni_uses_the_hostname_not_the_ip(monkeypatch) -> None:
    from tests.conftest import make_settings

    seen = {}

    async def lookup(host, port, timeout_seconds):
        return [ipaddress.ip_address("93.184.216.34")]

    async def connect(host, port, **kwargs):
        seen["host"] = host
        seen["sni"] = kwargs.get("server_hostname")
        seen["ssl"] = kwargs.get("ssl")
        body = b"HTTP/1.1 200 OK\r\n\r\n"
        return FakeReader(body), FakeWriter()

    monkeypatch.setattr(ssrf, "lookup_ips", lookup)
    monkeypatch.setattr(safe_http.asyncio, "open_connection", connect)
    await safe_http.safe_get("https://example.com/", make_settings())
    assert seen["host"] == "93.184.216.34"
    assert seen["sni"] == "example.com"
    assert isinstance(seen["ssl"], __import__("ssl").SSLContext)
