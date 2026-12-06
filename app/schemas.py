"""Schémas d'entrée et de sortie exposés dans l'OpenAPI."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

RecordType = Literal["A", "AAAA", "MX", "TXT", "CAA"]
ToolName = Literal["dns", "tls", "headers", "subnet"]


class ErrorBody(BaseModel):
    code: str
    message: str
    request_id: str | None = None
    details: dict = Field(default_factory=dict)


class ErrorResponse(BaseModel):
    error: ErrorBody


class SubnetQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cidr: str = Field(min_length=3, max_length=64, examples=["192.168.1.10/24"])


class SubnetInfo(BaseModel):
    input: str
    version: int
    network: str
    broadcast: str | None
    netmask: str
    wildcard: str
    prefix_length: int
    num_addresses: str
    usable_hosts: str
    first_host: str | None
    last_host: str | None
    is_private: bool
    is_global: bool
    is_loopback: bool
    is_link_local: bool
    history_id: str | None = None


class VlsmRequirement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=32, pattern=r"^[A-Za-z0-9_.:-]+$")
    hosts: int = Field(ge=1, le=1_048_576)

    @field_validator("hosts", mode="before")
    @classmethod
    def hosts_are_integers(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("Le nombre d'hôtes doit être un entier.")
        return value


class VlsmQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    network: str = Field(min_length=3, max_length=64, examples=["10.10.0.0/16"])
    requirements: list[VlsmRequirement] = Field(min_length=1, max_length=32)

    @model_validator(mode="after")
    def unique_names(self) -> "VlsmQuery":
        names = [item.name for item in self.requirements]
        if len(names) != len(set(names)):
            raise ValueError("Les noms de sous-réseaux doivent être uniques.")
        return self


class VlsmAllocation(BaseModel):
    name: str
    requested_hosts: int
    network: str
    prefix_length: int
    netmask: str
    broadcast: str | None
    first_host: str | None
    last_host: str | None
    usable_hosts: str
    size: str


class VlsmResult(BaseModel):
    base: str
    version: int
    allocations: list[VlsmAllocation]
    remaining_addresses: str
    next_available: str | None
    history_id: str | None = None


class DnsQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=253, examples=["example.com"])
    record_types: list[RecordType] = Field(
        default_factory=lambda: ["A", "AAAA", "MX", "TXT", "CAA"],
        min_length=1,
        max_length=5,
    )

    @field_validator("record_types")
    @classmethod
    def unique_types(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError("Types d'enregistrement en double.")
        return value


class AddressRecord(BaseModel):
    value: str
    ttl: int


class MxRecord(BaseModel):
    preference: int
    exchange: str
    ttl: int


class TextRecord(BaseModel):
    value: str
    ttl: int


class CaaRecord(BaseModel):
    flags: int
    tag: str
    value: str
    ttl: int


class DnsRecords(BaseModel):
    A: list[AddressRecord] = Field(default_factory=list)
    AAAA: list[AddressRecord] = Field(default_factory=list)
    MX: list[MxRecord] = Field(default_factory=list)
    TXT: list[TextRecord] = Field(default_factory=list)
    CAA: list[CaaRecord] = Field(default_factory=list)


class DnsResult(BaseModel):
    name: str
    status: Literal["ok", "nxdomain", "partial"]
    records: DnsRecords
    errors: dict[str, str]
    history_id: str | None = None


class TlsQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = Field(min_length=1, max_length=253, examples=["example.com"])
    port: int = Field(default=443, ge=1, le=65535)


class SubjectAltName(BaseModel):
    type: Literal["dns", "ip"]
    value: str


class TlsResult(BaseModel):
    host: str
    port: int
    resolved_address: str
    tls_version: str | None
    cipher: str | None
    subject: str
    issuer: str
    serial_number: str
    not_before: str
    not_after: str
    expired: bool
    not_yet_valid: bool
    days_remaining: int
    signature_algorithm: str
    public_key_type: str
    public_key_bits: int | None
    sha256_fingerprint: str
    subject_alternative_names: list[SubjectAltName]
    self_signed_hint: bool
    history_id: str | None = None


class HeaderQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=2048, examples=["https://example.com"])


class HeaderCheck(BaseModel):
    id: str
    title: str
    passed: bool
    score: int
    max_score: int
    detail: str


class HeaderPenalty(BaseModel):
    id: str
    points: int
    detail: str


class RedirectHop(BaseModel):
    status: int
    location: str


class HeaderAudit(BaseModel):
    url: str
    final_url: str
    status_code: int
    resolved_address: str
    score: int
    grade: Literal["A+", "A", "B", "C", "D", "F"]
    checks: list[HeaderCheck]
    penalties: list[HeaderPenalty]
    redirects: list[RedirectHop]
    history_id: str | None = None


class HistoryItem(BaseModel):
    id: str
    tool: ToolName
    target: str
    summary: dict
    created_at: datetime
    request_id: str | None = None


class HistoryPage(BaseModel):
    items: list[HistoryItem]
    next_cursor: str | None = None
