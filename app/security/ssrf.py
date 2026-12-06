"""Validation des cibles avant toute connexion sortante.

La décision « adresse publique » est prise sur l'adresse réellement résolue,
puis la connexion est épinglée sur cette adresse pour éviter un rebinding DNS
entre le contrôle et le connect.
"""

import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.errors import AppError

# Plages non routables, de documentation, de métadonnées cloud, et tunnels
# (6to4, Teredo, NAT64) qui peuvent réencapsuler une adresse privée.
_IPV4_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        # Azure WireServer : adresse publique à l'IANA, routée seulement dans Azure.
        "168.63.129.16/32",
    )
)
_IPV6_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "::/128",
        "::1/128",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/32",
        "2001:2::/48",
        "2001:db8::/32",
        "2002::/16",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)

_EXACT_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
        "kubernetes",
        "kubernetes.default",
        "kubernetes.default.svc",
        "kubernetes.default.svc.cluster.local",
    }
)
_BLOCKED_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".localdomain",
    ".intranet",
    ".lan",
    ".home",
    ".corp",
    ".home.arpa",
    ".invalid",
    ".test",
    ".onion",
)

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_DOTTED_QUAD = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
_HTTP_PORTS = frozenset({80, 443})
_MAX_RESOLVED = 16


@dataclass(frozen=True)
class ValidatedURL:
    scheme: str
    host: str
    port: int
    path: str
    query: str

    @property
    def is_ip(self) -> bool:
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return False
        return True


def unwrap_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Vrai pour loopback, privé, link-local, métadonnées, multicast et réservé."""
    ip = unwrap_ip(ip)
    networks = _IPV4_NETWORKS if isinstance(ip, ipaddress.IPv4Address) else _IPV6_NETWORKS
    if any(ip in network for network in networks):
        return True
    if (
        ip.is_multicast
        or ip.is_unspecified
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_private
        or ip.is_reserved
        or not ip.is_global
    ):
        return True
    return False


def _reject_obfuscated_ip(host: str) -> None:
    if host.startswith(("0x", "0X")) or re.fullmatch(r"\d+", host):
        raise AppError("invalid_target", "Littéral IP ambigu refusé.", 400)
    if re.fullmatch(r"[\d.]+", host) and not _DOTTED_QUAD.fullmatch(host):
        raise AppError("invalid_target", "Littéral IP ambigu refusé.", 400)
    if _DOTTED_QUAD.fullmatch(host):
        for part in host.split("."):
            if (len(part) > 1 and part.startswith("0")) or int(part) > 255:
                raise AppError("invalid_target", "Littéral IP ambigu refusé.", 400)


def _blocked_hostname(host: str) -> bool:
    return host in _EXACT_HOSTS or any(host.endswith(suffix) for suffix in _BLOCKED_SUFFIXES)


def normalize_host(host: str, *, allow_ip: bool) -> str:
    """Normalise un hôte (IDNA ou IP canonique) ou lève une AppError."""
    cleaned = host.strip().lower().rstrip(".")
    if not cleaned or len(cleaned) > 253 or "%" in cleaned:
        raise AppError("invalid_target", "Nom d'hôte invalide.", 400)
    looks_numeric = bool(
        re.fullmatch(r"[\d.]+", cleaned) or cleaned.startswith(("0x", "0X")) or ":" in cleaned
    )
    if looks_numeric or _is_ip(cleaned):
        _reject_obfuscated_ip(cleaned)
        try:
            ip = unwrap_ip(ipaddress.ip_address(cleaned))
        except ValueError as exc:
            raise AppError("invalid_target", "Adresse IP invalide.", 400) from exc
        if not allow_ip:
            raise AppError("invalid_target", "Un nom de domaine est requis.", 400)
        if is_blocked_ip(ip):
            raise AppError("ssrf_blocked", "Adresse non publique refusée.", 400)
        return str(ip)
    try:
        ascii_host = cleaned.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise AppError("invalid_target", "Nom d'hôte invalide.", 400) from exc
    if _blocked_hostname(ascii_host):
        raise AppError("ssrf_blocked", "Nom d'hôte non autorisé.", 400)
    labels = ascii_host.split(".")
    if len(labels) < 2 or any(_LABEL.fullmatch(label) is None for label in labels):
        raise AppError("invalid_target", "Nom d'hôte invalide.", 400)
    return ascii_host


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _reject_dangerous_url_text(url: str) -> None:
    if len(url) > 2048 or not url:
        raise AppError("invalid_target", "URL invalide.", 400)
    if any(char in url for char in ("\r", "\n", "\x00", "\\", " ", "\t")):
        raise AppError("invalid_target", "URL invalide.", 400)
    lowered = url.lower()
    if any(token in lowered for token in ("%0d", "%0a", "%00", "%5c")):
        raise AppError("invalid_target", "URL invalide.", 400)


def validate_http_url(url: str, *, allowed_ports: frozenset[int] = _HTTP_PORTS) -> ValidatedURL:
    """Accepte uniquement http(s), sans userinfo, sur un port autorisé."""
    _reject_dangerous_url_text(url)
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise AppError("invalid_target", "URL invalide.", 400) from exc
    if parts.scheme not in {"http", "https"}:
        raise AppError("invalid_target", "Schéma non autorisé.", 400)
    if parts.username or parts.password or "@" in parts.netloc:
        raise AppError("invalid_target", "Identifiants interdits dans l'URL.", 400)
    host = parts.hostname
    if not host:
        raise AppError("invalid_target", "Hôte manquant.", 400)
    try:
        port = parts.port
    except ValueError as exc:
        raise AppError("invalid_target", "Port invalide.", 400) from exc
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    if port not in allowed_ports:
        raise AppError("port_not_allowed", "Port non autorisé.", 400)
    normalized = normalize_host(host, allow_ip=True)
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    try:
        path.encode("ascii")
        parts.query.encode("ascii")
    except UnicodeEncodeError as exc:
        raise AppError("invalid_target", "URL non ASCII refusée.", 400) from exc
    if any(char in path or char in parts.query for char in ("\r", "\n", " ")):
        raise AppError("invalid_target", "URL invalide.", 400)
    return ValidatedURL(
        scheme=parts.scheme,
        host=normalized,
        port=port,
        path=path,
        query=parts.query,
    )


def validate_dns_name(name: str) -> str:
    if any(char in name for char in "\r\n\x00\\/@ \t") or "://" in name:
        raise AppError("invalid_target", "Nom DNS invalide.", 400)
    return normalize_host(name.strip(), allow_ip=False)


def validate_tls_target(host: str, port: int) -> tuple[str, int]:
    if port not in {443, 8443}:
        raise AppError("port_not_allowed", "Port TLS non autorisé.", 400)
    if any(char in host for char in "\r\n\x00\\/@ \t") or "://" in host:
        raise AppError("invalid_target", "Hôte invalide.", 400)
    return normalize_host(host.strip(), allow_ip=True), port


def absolute_url(target: ValidatedURL) -> str:
    host = f"[{target.host}]" if ":" in target.host else target.host
    default_port = 443 if target.scheme == "https" else 80
    netloc = host if target.port == default_port else f"{host}:{target.port}"
    if target.query:
        return f"{target.scheme}://{netloc}{target.path}?{target.query}"
    return f"{target.scheme}://{netloc}{target.path}"


def host_header(target: ValidatedURL) -> str:
    host = f"[{target.host}]" if ":" in target.host else target.host
    default_port = 443 if target.scheme == "https" else 80
    if target.port == default_port:
        return host
    return f"{host}:{target.port}"


def require_public_addresses(
    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address],
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Refuse le lot entier si une adresse n'est pas publique."""
    if not addresses:
        raise AppError("dns_resolution_failed", "Aucune adresse résolue.", 502)
    unique: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    seen: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for address in addresses:
        ip = unwrap_ip(address)
        if ip in seen:
            continue
        seen.add(ip)
        unique.append(ip)
    if len(unique) > _MAX_RESOLVED:
        raise AppError("dns_resolution_failed", "Trop d'adresses résolues.", 502)
    if any(is_blocked_ip(ip) for ip in unique):
        raise AppError(
            "ssrf_blocked",
            "La résolution DNS a renvoyé une adresse non publique.",
            400,
        )
    return unique


async def lookup_ips(
    host: str, port: int, timeout_seconds: float
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Résout le nom. Le contrôle de plage est fait par l'appelant sur le résultat."""
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, port, type=socket.SOCK_STREAM),
            timeout_seconds,
        )
    except TimeoutError as exc:
        raise AppError("dns_timeout", "Résolution DNS expirée.", 504) from exc
    except socket.gaierror as exc:
        raise AppError("dns_resolution_failed", "Résolution DNS impossible.", 502) from exc
    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for *_, sockaddr in infos:
        try:
            addresses.append(ipaddress.ip_address(sockaddr[0]))
        except ValueError:
            continue
    if not addresses:
        raise AppError("dns_resolution_failed", "Résolution DNS impossible.", 502)
    return addresses


async def resolve_public_ips(
    host: str,
    port: int,
    timeout_seconds: float,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Retourne des IP publiques. Une seule adresse privée dans le lot refuse tout."""
    if _is_ip(host):
        ip = unwrap_ip(ipaddress.ip_address(host))
        return require_public_addresses([ip])
    return require_public_addresses(await lookup_ips(host, port, timeout_seconds))
