"""Résolution DNS via des résolveurs publics fixes, jamais choisis par l'appelant."""

import ipaddress

import dns.asyncresolver
import dns.exception
import dns.rdata
import dns.resolver

from app.config import Settings
from app.errors import AppError
from app.logging_config import get_logger
from app.security.ssrf import is_blocked_ip, validate_dns_name

logger = get_logger("dns")

RECORD_TYPES = ("A", "AAAA", "MX", "TXT", "CAA")
_MAX_RECORDS = 20
_MAX_TEXT = 300


def trim(value: str, limit: int = _MAX_TEXT) -> str:
    if len(value) <= limit:
        return value
    return value[:limit] + "…"


def parse_resolvers(settings: Settings) -> list[str]:
    raw = [part.strip() for part in settings.dns_resolvers.split(",") if part.strip()]
    if not raw or len(raw) > 4:
        raise AppError("configuration_error", "Résolveurs DNS invalides.", 500)
    addresses: list[str] = []
    for item in raw:
        try:
            ip = ipaddress.ip_address(item)
        except ValueError as exc:
            raise AppError("configuration_error", "Résolveur DNS invalide.", 500) from exc
        if settings.environment == "production" and is_blocked_ip(ip):
            raise AppError("configuration_error", "Résolveur DNS non public.", 500)
        addresses.append(str(ip))
    return addresses


def format_rdata(rdtype: str, rdata: dns.rdata.Rdata, ttl: int) -> dict:
    if rdtype in {"A", "AAAA"}:
        return {"value": rdata.address, "ttl": ttl}
    if rdtype == "MX":
        return {
            "preference": int(rdata.preference),
            "exchange": str(rdata.exchange).rstrip("."),
            "ttl": ttl,
        }
    if rdtype == "TXT":
        chunks = [part.decode("utf-8", errors="replace") for part in rdata.strings]
        return {"value": trim("".join(chunks)), "ttl": ttl}
    tag = (
        rdata.tag.decode("ascii", errors="replace")
        if isinstance(rdata.tag, bytes)
        else str(rdata.tag)
    )
    raw_value = rdata.value
    if isinstance(raw_value, bytes):
        text = raw_value.decode("utf-8", errors="replace")
    else:
        text = str(raw_value)
    return {"flags": int(rdata.flags), "tag": tag, "value": trim(text), "ttl": ttl}


def _resolver(settings: Settings) -> dns.asyncresolver.Resolver:
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = parse_resolvers(settings)
    resolver.port = 53
    resolver.timeout = settings.dns_timeout_seconds
    resolver.lifetime = settings.dns_timeout_seconds
    resolver.search = []
    resolver.use_search_by_default = False
    return resolver


async def query_type(name: str, rdtype: str, settings: Settings) -> list[dict]:
    resolver = _resolver(settings)
    answer = await resolver.resolve(name, rdtype, search=False)
    ttl = int(answer.rrset.ttl) if answer.rrset is not None else 0
    return [format_rdata(rdtype, rdata, ttl) for rdata in answer][:_MAX_RECORDS]


async def lookup_name(name: str, record_types: list[str], settings: Settings) -> dict:
    normalized = validate_dns_name(name)
    unknown = [item for item in record_types if item not in RECORD_TYPES]
    if unknown or len(set(record_types)) != len(record_types):
        raise AppError("validation_error", "Types d'enregistrement invalides.", 422)
    parse_resolvers(settings)
    records: dict[str, list[dict]] = {}
    errors: dict[str, str] = {}
    nxdomain = False
    for rdtype in record_types:
        try:
            records[rdtype] = await query_type(normalized, rdtype, settings)
        except dns.resolver.NXDOMAIN:
            nxdomain = True
            records[rdtype] = []
        except dns.resolver.NoAnswer:
            records[rdtype] = []
        except dns.exception.Timeout:
            records[rdtype] = []
            errors[rdtype] = "timeout"
        except dns.resolver.NoNameservers:
            records[rdtype] = []
            errors[rdtype] = "no_nameservers"
        except Exception as exc:
            logger.warning(
                "requête DNS échouée", extra={"error_type": type(exc).__name__, "rdtype": rdtype}
            )
            records[rdtype] = []
            errors[rdtype] = "lookup_failed"
    if errors and all(errors.get(rdtype) == "timeout" for rdtype in record_types):
        status = "timeout"
    elif nxdomain and not any(records.values()):
        status = "nxdomain"
    elif errors:
        status = "partial"
    else:
        status = "ok"
    return {"name": normalized, "status": status, "records": records, "errors": errors}
