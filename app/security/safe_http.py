"""Client HTTP minimal qui ne se connecte qu'à une adresse déjà validée."""

import asyncio
import ssl
from dataclasses import dataclass
from urllib.parse import urljoin

from app.config import Settings
from app.errors import AppError
from app.logging_config import get_logger
from app.security.ssrf import (
    ValidatedURL,
    absolute_url,
    host_header,
    resolve_public_ips,
    validate_http_url,
)

logger = get_logger("http")

_REDIRECTS = frozenset({301, 302, 303, 307, 308})
_CONNECT_ATTEMPTS = 4


@dataclass(frozen=True)
class FetchResult:
    status: int
    headers: list[tuple[str, str]]
    final_url: str
    redirects: list[dict[str, object]]
    resolved_address: str


def verified_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def inspection_context() -> ssl.SSLContext:
    """Contexte qui récupère le certificat feuille sans lui faire confiance.

    Le pair TCP a déjà été limité à une adresse publique validée. Désactiver
    la vérification est le but de l'inspection : un certificat expiré ou
    auto-signé doit rester lisible.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _request_bytes(target: ValidatedURL) -> bytes:
    path = target.path or "/"
    if target.query:
        path = f"{path}?{target.query}"
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host_header(target)}",
        "User-Agent: VoidLarkAudit/0.1",
        "Accept: */*",
        "Accept-Encoding: identity",
        "Connection: close",
        "",
        "",
    ]
    return "\r\n".join(lines).encode("ascii")


def _parse_headers(blob: bytes, limit: int) -> tuple[int, list[tuple[str, str]]]:
    if len(blob) > limit:
        raise AppError("response_too_large", "En-têtes de réponse trop volumineux.", 502)
    try:
        text = blob.decode("iso-8859-1")
    except UnicodeError as exc:
        raise AppError("invalid_response", "En-têtes illisibles.", 502) from exc
    if "\n" in text.replace("\r\n", ""):
        raise AppError("invalid_response", "Pliage d'en-tête refusé.", 502)
    lines = text.split("\r\n")
    if not lines or not lines[0]:
        raise AppError("invalid_response", "Réponse HTTP incomplète.", 502)
    status_line = lines[0]
    parts = status_line.split(" ", 2)
    if (
        len(parts) < 2
        or parts[0] not in {"HTTP/1.0", "HTTP/1.1"}
        or not parts[1].isdigit()
        or not 100 <= int(parts[1]) <= 599
    ):
        raise AppError("invalid_response", "Ligne d'état invalide.", 502)
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line or line[0] in " \t":
            raise AppError("invalid_response", "Pliage d'en-tête refusé.", 502)
        name, separator, value = line.partition(":")
        if separator != ":" or not name or any(char.isspace() for char in name):
            raise AppError("invalid_response", "En-tête invalide.", 502)
        if not all(33 <= ord(char) <= 126 for char in name):
            raise AppError("invalid_response", "En-tête invalide.", 502)
        if "\x00" in value:
            raise AppError("invalid_response", "En-tête invalide.", 502)
        headers.append((name, value.strip()))
    return int(parts[1]), headers


async def _read_headers(
    reader: asyncio.StreamReader, settings: Settings
) -> tuple[int, list[tuple[str, str]]]:
    buffer = bytearray()
    marker = b"\r\n\r\n"
    try:
        while marker not in buffer:
            if len(buffer) > settings.http_max_header_bytes:
                raise AppError("response_too_large", "En-têtes de réponse trop volumineux.", 502)
            chunk = await asyncio.wait_for(reader.read(1024), settings.http_read_timeout_seconds)
            if not chunk:
                break
            buffer.extend(chunk)
    except TimeoutError as exc:
        raise AppError("connection_timeout", "Lecture expirée.", 504) from exc
    if marker not in buffer:
        raise AppError("invalid_response", "Réponse HTTP incomplète.", 502)
    head = bytes(buffer.split(marker, 1)[0])
    return _parse_headers(head, settings.http_max_header_bytes)


async def open_pinned(
    ip: str,
    port: int,
    *,
    ssl_context: ssl.SSLContext | None,
    server_hostname: str | None,
    timeout_seconds: float,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    kwargs: dict[str, object] = {}
    if ssl_context is not None:
        kwargs["ssl"] = ssl_context
        kwargs["server_hostname"] = server_hostname
        kwargs["ssl_handshake_timeout"] = timeout_seconds
    try:
        return await asyncio.wait_for(
            asyncio.open_connection(ip, port, **kwargs),
            timeout_seconds,
        )
    except TimeoutError as exc:
        raise AppError("connection_timeout", "Connexion expirée.", 504) from exc
    except ssl.SSLCertVerificationError as exc:
        raise AppError("tls_verification_failed", "Vérification TLS échouée.", 502) from exc
    except ssl.SSLError as exc:
        raise AppError("tls_handshake_failed", "Négociation TLS échouée.", 502) from exc
    except OSError as exc:
        logger.warning("connexion refusée", extra={"error_type": type(exc).__name__})
        raise AppError("connection_failed", "Connexion impossible.", 502) from exc


def _header(headers: list[tuple[str, str]], name: str) -> str | None:
    target = name.lower()
    for key, value in headers:
        if key.lower() == target:
            return value
    return None


async def _exchange(
    target: ValidatedURL,
    settings: Settings,
) -> tuple[int, list[tuple[str, str]], str]:
    addresses = await resolve_public_ips(target.host, target.port, settings.dns_timeout_seconds)
    ssl_context = verified_context() if target.scheme == "https" else None
    last_error: AppError | None = None
    for ip in addresses[:_CONNECT_ATTEMPTS]:
        try:
            reader, writer = await open_pinned(
                str(ip),
                target.port,
                ssl_context=ssl_context,
                server_hostname=target.host,
                timeout_seconds=settings.http_connect_timeout_seconds,
            )
        except AppError as exc:
            last_error = exc
            continue
        try:
            writer.write(_request_bytes(target))
            await writer.drain()
            status, headers = await _read_headers(reader, settings)
            return status, headers, str(ip)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, RuntimeError):
                logger.debug("fermeture de socket incomplète")
    if last_error is not None:
        raise last_error
    raise AppError("connection_failed", "Connexion impossible.", 502)


async def safe_get(url: str, settings: Settings) -> FetchResult:
    """GET avec redirections bornées, revalidées à chaque saut."""
    current = url
    redirects: list[dict[str, object]] = []
    for hop in range(settings.http_max_redirects + 1):
        target = validate_http_url(current)
        status, headers, ip = await _exchange(target, settings)
        if status not in _REDIRECTS:
            return FetchResult(
                status=status,
                headers=headers,
                final_url=absolute_url(target),
                redirects=redirects,
                resolved_address=ip,
            )
        location = _header(headers, "location")
        if not location or len(location) > 2048:
            raise AppError("invalid_redirect", "Redirection sans cible utilisable.", 502)
        if hop >= settings.http_max_redirects:
            raise AppError("too_many_redirects", "Trop de redirections.", 502)
        nxt = urljoin(absolute_url(target), location.strip())
        redirects.append({"status": status, "location": nxt})
        logger.info("redirection", extra={"hop": hop + 1, "status_code": status})
        current = nxt
    raise AppError("too_many_redirects", "Trop de redirections.", 502)


@dataclass(frozen=True)
class PeerCertificate:
    der: bytes
    tls_version: str | None
    cipher: str | None
    resolved_address: str
    host: str
    port: int


async def fetch_peer_certificate(host: str, port: int, settings: Settings) -> PeerCertificate:
    from app.security.ssrf import validate_tls_target

    normalized, allowed_port = validate_tls_target(host, port)
    addresses = await resolve_public_ips(normalized, allowed_port, settings.dns_timeout_seconds)
    context = inspection_context()
    last_error: AppError | None = None
    for ip in addresses[:_CONNECT_ATTEMPTS]:
        try:
            _reader, writer = await open_pinned(
                str(ip),
                allowed_port,
                ssl_context=context,
                server_hostname=normalized,
                timeout_seconds=settings.http_connect_timeout_seconds,
            )
        except AppError as exc:
            last_error = exc
            continue
        try:
            ssl_object = writer.get_extra_info("ssl_object")
            if ssl_object is None:
                raise AppError("tls_failed", "Négociation TLS impossible.", 502)
            der = ssl_object.getpeercert(binary_form=True)
            if not der:
                raise AppError("tls_failed", "Certificat absent.", 502)
            cipher = ssl_object.cipher()
            return PeerCertificate(
                der=der,
                tls_version=ssl_object.version(),
                cipher=cipher[0] if cipher else None,
                resolved_address=str(ip),
                host=normalized,
                port=allowed_port,
            )
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, RuntimeError):
                logger.debug("fermeture de socket incomplète")
    if last_error is not None:
        raise last_error
    raise AppError("tls_failed", "Négociation TLS impossible.", 502)
