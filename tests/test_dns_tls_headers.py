import ipaddress
from datetime import UTC, datetime, timedelta

import dns.exception
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from tests.conftest import make_settings, open_client
from tests.fakes import FakeReader, FakeSSL, FakeWriter

from app.errors import AppError
from app.security import safe_http, ssrf
from app.security.safe_http import PeerCertificate
from app.services import dns_lookup
from app.services.headers_audit import grade_headers
from app.services.tls_inspect import parse_certificate

STRONG_HEADERS = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "geolocation=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
]


def test_perfect_grade_and_penalties() -> None:
    perfect = grade_headers(STRONG_HEADERS, "https")
    assert perfect["score"] == 100
    assert perfect["grade"] == "A+"
    weak = grade_headers([], "https")
    assert weak["grade"] == "F"
    assert weak["score"] == 5
    penalized = grade_headers(
        [
            *STRONG_HEADERS,
            ("Server", "nginx"),
            ("X-Powered-By", "PHP"),
            ("Access-Control-Allow-Origin", "*"),
        ],
        "https",
    )
    assert penalized["score"] == 90
    assert penalized["grade"] == "A"
    http_hsts = grade_headers(
        [("Strict-Transport-Security", "max-age=31536000; includeSubDomains")], "http"
    )
    assert next(item for item in http_hsts["checks"] if item["id"] == "hsts")["score"] == 0


def test_cookie_scoring() -> None:
    good = grade_headers([("Set-Cookie", "a=b; Secure; HttpOnly; SameSite=Lax")], "https")
    assert next(item for item in good["checks"] if item["id"] == "cookies")["score"] == 5
    partial = grade_headers([("Set-Cookie", "a=b; Secure; HttpOnly")], "https")
    assert next(item for item in partial["checks"] if item["id"] == "cookies")["score"] == 3
    bad = grade_headers([("Set-Cookie", "a=b")], "https")
    assert next(item for item in bad["checks"] if item["id"] == "cookies")["score"] == 0


def test_dns_rdata_formatting() -> None:
    a_record = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "93.184.216.34")
    aaaa = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.AAAA, "2606:4700:4700::1111")
    mx = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.MX, "10 mail.example.com.")
    txt = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.TXT, '"v=spf1" "-all"')
    caa = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.CAA, '0 issue "letsencrypt.org"')
    assert dns_lookup.format_rdata("A", a_record, 60)["value"] == "93.184.216.34"
    assert dns_lookup.format_rdata("AAAA", aaaa, 60)["value"] == "2606:4700:4700::1111"
    assert dns_lookup.format_rdata("MX", mx, 60) == {
        "preference": 10,
        "exchange": "mail.example.com",
        "ttl": 60,
    }
    assert dns_lookup.format_rdata("TXT", txt, 30)["value"] == "v=spf1-all"
    caa_item = dns_lookup.format_rdata("CAA", caa, 30)
    assert caa_item["tag"] == "issue"
    assert caa_item["value"] == "letsencrypt.org"
    assert caa_item["flags"] == 0


def test_public_resolvers_are_required_in_production() -> None:
    assert dns_lookup.parse_resolvers(make_settings()) == ["1.1.1.1", "8.8.8.8"]
    with pytest.raises(AppError) as caught:
        dns_lookup.parse_resolvers(
            make_settings(environment="production", dns_resolvers="169.254.169.254")
        )
    assert caught.value.code == "configuration_error"
    assert dns_lookup.parse_resolvers(
        make_settings(environment="development", dns_resolvers="127.0.0.1")
    ) == ["127.0.0.1"]


@pytest.mark.asyncio
async def test_dns_lookup_route_uses_the_service_and_not_the_target(monkeypatch) -> None:
    called = []

    async def fake_query(name, rdtype, settings):
        called.append((name, rdtype))
        if rdtype == "A":
            return [{"value": "93.184.216.34", "ttl": 60}]
        if rdtype == "MX":
            return [{"preference": 10, "exchange": "mail.example.com", "ttl": 60}]
        if rdtype == "TXT":
            return [{"value": "hello", "ttl": 60}]
        if rdtype == "CAA":
            return [{"flags": 0, "tag": "issue", "value": "letsencrypt.org", "ttl": 60}]
        return []

    monkeypatch.setattr(dns_lookup, "query_type", fake_query)
    async with open_client() as client:
        response = await client.post(
            "/v1/dns/lookup", json={"name": "example.com", "record_types": ["A", "MX"]}
        )
        refused = await client.post("/v1/dns/lookup", json={"name": "127.0.0.1"})
        local = await client.post("/v1/dns/lookup", json={"name": "metadata.google.internal"})
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["records"]["A"][0]["value"] == "93.184.216.34"
    assert body["records"]["MX"][0]["exchange"] == "mail.example.com"
    assert refused.status_code == 400
    assert local.json()["error"]["code"] == "ssrf_blocked"
    assert all(name == "example.com" for name, _ in called)


@pytest.mark.asyncio
async def test_dns_status_mapping(monkeypatch) -> None:
    async def nxdomain(name, rdtype, settings):
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns_lookup, "query_type", nxdomain)
    payload = await dns_lookup.lookup_name("example.com", ["A"], make_settings())
    assert payload["status"] == "nxdomain"

    async def timeout(name, rdtype, settings):
        raise dns.exception.Timeout()

    monkeypatch.setattr(dns_lookup, "query_type", timeout)
    async with open_client() as client:
        response = await client.post(
            "/v1/dns/lookup", json={"name": "example.com", "record_types": ["A"]}
        )
    assert response.status_code == 504
    assert response.json()["error"]["code"] == "dns_timeout"

    async def mixed(name, rdtype, settings):
        if rdtype == "A":
            return [{"value": "1.1.1.1", "ttl": 1}]
        raise dns.exception.Timeout()

    monkeypatch.setattr(dns_lookup, "query_type", mixed)
    partial = await dns_lookup.lookup_name("example.com", ["A", "AAAA"], make_settings())
    assert partial["status"] == "partial"
    assert partial["errors"]["AAAA"] == "timeout"


def _self_signed_der() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0x10)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.DER)


def test_certificate_parser() -> None:
    peer = PeerCertificate(
        der=_self_signed_der(),
        tls_version="TLSv1.3",
        cipher="TLS_AES_128_GCM_SHA256",
        resolved_address="93.184.216.34",
        host="example.com",
        port=443,
    )
    parsed = parse_certificate(peer)
    assert parsed["public_key_type"] == "rsa"
    assert parsed["public_key_bits"] == 2048
    assert parsed["self_signed_hint"] is True
    assert parsed["expired"] is False
    assert parsed["subject_alternative_names"] == [{"type": "dns", "value": "example.com"}]
    assert parsed["signature_algorithm"] == "sha256WithRSAEncryption"
    assert parsed["serial_number"] == "10"


@pytest.mark.asyncio
async def test_tls_route_blocks_metadata_and_reads_a_pinned_certificate(monkeypatch) -> None:
    connections = []

    async def lookup(host, port, timeout_seconds):
        if host == "example.com":
            return [ipaddress.ip_address("93.184.216.34")]
        raise AssertionError(host)

    async def connect(host, port, **kwargs):
        connections.append((host, kwargs.get("server_hostname")))
        return FakeReader(b""), FakeWriter(FakeSSL(_self_signed_der()))

    monkeypatch.setattr(ssrf, "lookup_ips", lookup)
    monkeypatch.setattr(safe_http.asyncio, "open_connection", connect)
    async with open_client() as client:
        blocked = await client.post("/v1/tls/inspect", json={"host": "169.254.169.254"})
        ok = await client.post("/v1/tls/inspect", json={"host": "example.com", "port": 443})
        bad_port = await client.post("/v1/tls/inspect", json={"host": "example.com", "port": 22})
    assert blocked.status_code == 400
    assert blocked.json()["error"]["code"] == "ssrf_blocked"
    assert bad_port.json()["error"]["code"] == "port_not_allowed"
    assert ok.status_code == 200
    assert ok.json()["resolved_address"] == "93.184.216.34"
    assert connections == [("93.184.216.34", "example.com")]


@pytest.mark.asyncio
async def test_header_audit_route(monkeypatch) -> None:
    async def lookup(host, port, timeout_seconds):
        assert host == "example.com"
        return [ipaddress.ip_address("93.184.216.34")]

    async def connect(host, port, **kwargs):
        lines = [b"HTTP/1.1 200 OK"]
        for name, value in STRONG_HEADERS:
            lines.append(f"{name}: {value}".encode())
        lines.extend([b"", b""])
        writer = FakeWriter()
        reader = FakeReader(b"\r\n".join(lines))
        return reader, writer

    monkeypatch.setattr(ssrf, "lookup_ips", lookup)
    monkeypatch.setattr(safe_http.asyncio, "open_connection", connect)
    async with open_client() as client:
        blocked = await client.post("/v1/headers/audit", json={"url": "http://127.0.0.1/"})
        audited = await client.post(
            "/v1/headers/audit", json={"url": "https://example.com/accueil"}
        )
    assert blocked.status_code == 400
    assert blocked.json()["error"]["code"] == "ssrf_blocked"
    assert audited.status_code == 200
    assert audited.json()["grade"] == "A+"
    assert audited.json()["resolved_address"] == "93.184.216.34"
    assert audited.json()["final_url"] == "https://example.com/accueil"
