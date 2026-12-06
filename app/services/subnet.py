"""Calcul d'un réseau et découpage VLSM."""

import ipaddress
from dataclasses import dataclass

from app.errors import AppError


@dataclass(frozen=True)
class HostRequest:
    name: str
    hosts: int


def _usable(network: ipaddress._BaseNetwork) -> tuple[str, str | None, str | None]:
    total = network.num_addresses
    if network.version == 4 and network.prefixlen <= 30:
        usable = total - 2
        first = str(network.network_address + 1)
        last = str(network.broadcast_address - 1)
    else:
        usable = total
        first = str(network.network_address)
        last = str(network.broadcast_address)
    return str(usable), first if usable else None, last if usable else None


def describe_network(network: ipaddress._BaseNetwork) -> dict:
    usable, first, last = _usable(network)
    broadcast = str(network.broadcast_address) if network.version == 4 else None
    return {
        "network": str(network),
        "broadcast": broadcast,
        "netmask": str(network.netmask),
        "wildcard": str(network.hostmask),
        "prefix_length": network.prefixlen,
        "num_addresses": str(network.num_addresses),
        "usable_hosts": usable,
        "first_host": first,
        "last_host": last,
        "is_private": bool(network.is_private),
        "is_global": bool(network.is_global),
        "is_loopback": bool(network.is_loopback),
        "is_link_local": bool(network.is_link_local),
    }


def subnet_info(cidr: str) -> dict:
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise AppError("validation_error", "CIDR invalide.", 422) from exc
    payload = describe_network(network)
    payload["input"] = cidr.strip()
    payload["version"] = network.version
    return payload


def _prefix_for(hosts: int, version: int) -> int:
    if version == 4:
        needed = max(hosts + 2, 4)
        width = 32
    else:
        needed = max(hosts, 1)
        width = 128
    size = 1
    while size < needed:
        size <<= 1
    prefix = width - (size.bit_length() - 1)
    if prefix < 0:
        raise AppError("vlsm_exhausted", "La demande dépasse la taille d'une adresse.", 422)
    return prefix


def allocate_vlsm(cidr: str, requirements: list[HostRequest]) -> dict:
    try:
        base = ipaddress.ip_network(cidr, strict=True)
    except ValueError as exc:
        raise AppError(
            "validation_error",
            "Le réseau VLSM doit être l'adresse réseau, sans bits d'hôte.",
            422,
        ) from exc
    ordered = sorted(enumerate(requirements), key=lambda pair: (-pair[1].hosts, pair[0]))
    width = 32 if base.version == 4 else 128
    cursor = int(base.network_address)
    end = int(base.broadcast_address)
    allocations: list[dict] = []
    for _, requirement in ordered:
        prefix = _prefix_for(requirement.hosts, base.version)
        block = 1 << (width - prefix)
        if cursor % block != 0:
            cursor = ((cursor // block) + 1) * block
        if cursor + block - 1 > end:
            raise AppError(
                "vlsm_exhausted",
                "L'espace restant ne couvre pas toutes les demandes.",
                422,
                {"name": requirement.name, "requested_hosts": requirement.hosts},
            )
        network = ipaddress.ip_network((cursor, prefix))
        usable, first, last = _usable(network)
        allocations.append(
            {
                "name": requirement.name,
                "requested_hosts": requirement.hosts,
                "network": str(network),
                "prefix_length": prefix,
                "netmask": str(network.netmask),
                "broadcast": str(network.broadcast_address) if base.version == 4 else None,
                "first_host": first,
                "last_host": last,
                "usable_hosts": usable,
                "size": str(network.num_addresses),
            }
        )
        cursor += block
    remaining = end - cursor + 1 if cursor <= end else 0
    next_available = str(ipaddress.ip_address(cursor)) if cursor <= end else None
    return {
        "base": str(base),
        "version": base.version,
        "allocations": allocations,
        "remaining_addresses": str(remaining),
        "next_available": next_available,
    }
