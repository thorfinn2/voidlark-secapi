"""Lecture du certificat feuille présenté par un hôte public."""

from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from app.config import Settings
from app.errors import AppError
from app.security.safe_http import PeerCertificate, fetch_peer_certificate

_SIGNATURES = {
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}


def _key_info(certificate: x509.Certificate) -> tuple[str, int | None]:
    public_key = certificate.public_key()
    if isinstance(public_key, rsa.RSAPublicKey):
        return "rsa", public_key.key_size
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return "ec", public_key.key_size
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "ed25519", None
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "ed448", None
    if isinstance(public_key, dsa.DSAPublicKey):
        return "dsa", public_key.key_size
    return public_key.__class__.__name__, getattr(public_key, "key_size", None)


def _names(certificate: x509.Certificate) -> list[dict[str, str]]:
    try:
        extension = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []
    names: list[dict[str, str]] = []
    for entry in extension.value:
        if isinstance(entry, x509.DNSName):
            names.append({"type": "dns", "value": entry.value})
        elif isinstance(entry, x509.IPAddress):
            names.append({"type": "ip", "value": str(entry.value)})
    return names


def _fingerprint(certificate: x509.Certificate) -> str:
    digest = certificate.fingerprint(hashes.SHA256()).hex()
    return ":".join(digest[index : index + 2] for index in range(0, len(digest), 2))


def parse_certificate(peer: PeerCertificate) -> dict:
    try:
        certificate = x509.load_der_x509_certificate(peer.der)
    except ValueError as exc:
        raise AppError("tls_failed", "Certificat illisible.", 502) from exc
    now = datetime.now(UTC)
    not_before = certificate.not_valid_before_utc
    not_after = certificate.not_valid_after_utc
    key_type, key_bits = _key_info(certificate)
    oid = certificate.signature_algorithm_oid.dotted_string
    return {
        "host": peer.host,
        "port": peer.port,
        "resolved_address": peer.resolved_address,
        "tls_version": peer.tls_version,
        "cipher": peer.cipher,
        "subject": certificate.subject.rfc4514_string(),
        "issuer": certificate.issuer.rfc4514_string(),
        "serial_number": format(certificate.serial_number, "x"),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "expired": now > not_after,
        "not_yet_valid": now < not_before,
        "days_remaining": (not_after - now).days,
        "signature_algorithm": _SIGNATURES.get(oid, oid),
        "public_key_type": key_type,
        "public_key_bits": key_bits,
        "sha256_fingerprint": _fingerprint(certificate),
        "subject_alternative_names": _names(certificate),
        "self_signed_hint": certificate.issuer == certificate.subject,
    }


async def inspect_host(host: str, port: int, settings: Settings) -> dict:
    peer = await fetch_peer_certificate(host, port, settings)
    return parse_certificate(peer)
