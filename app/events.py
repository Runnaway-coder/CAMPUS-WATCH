from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_EVENT_TYPE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_MAC = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
SUPPORTED_EVENT_TYPES = {
    "network.tcp.syn", "endpoint.auth.failure", "network.arp.claim",
    "network.dns.query", "network.tcp.flow", "wireless.deauth",
    "wireless.beacon", "security.alert",
}


class TelemetryEvent(BaseModel):
    """Canonical v1 event envelope; endpoint and network vendors normalize into this contract."""
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    schema_version: Literal["1.0"] = "1.0"
    event_id: UUID = Field(default_factory=uuid4)
    sensor_id: str = Field(min_length=1, max_length=96, pattern=r"^[A-Za-z0-9_.:-]+$")
    source_type: str = Field(min_length=1, max_length=32, pattern=r"^[a-z][a-z0-9_-]*$")
    event_type: str = Field(min_length=1, max_length=64)
    observed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    src_ip: str | None = Field(default=None, max_length=64)
    dst_ip: str | None = Field(default=None, max_length=64)
    src_mac: str | None = Field(default=None, max_length=32)
    dst_mac: str | None = Field(default=None, max_length=32)
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=16)
    bytes_out: int | None = Field(default=None, ge=0, le=2**63 - 1)
    payload_bytes: int | None = Field(default=None, ge=0, le=65535)
    query_name: str | None = Field(default=None, max_length=253)
    ssid: str | None = Field(default=None, max_length=128)
    bssid: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("event_type")
    @classmethod
    def valid_event_type(cls, value: str) -> str:
        if not _EVENT_TYPE.fullmatch(value):
            raise ValueError("event_type must be a lowercase dotted identifier")
        if value not in SUPPORTED_EVENT_TYPES:
            raise ValueError("unsupported event_type; normalize to one of the published v1 event types")
        return value

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def valid_ip(cls, value: str | None) -> str | None:
        return str(ipaddress.ip_address(value)) if value is not None else None

    @field_validator("src_mac", "dst_mac", "bssid")
    @classmethod
    def valid_mac(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.lower().replace("-", ":")
        if not _MAC.fullmatch(value):
            raise ValueError("MAC address must be six colon-separated octets")
        return value

    @field_validator("observed_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("observed_at must include a timezone")
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def bound_metadata(self) -> TelemetryEvent:
        if len(json.dumps(self.metadata, default=str).encode("utf-8")) > 8192:
            raise ValueError("metadata exceeds 8 KiB")
        return self


class EventBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[TelemetryEvent] = Field(min_length=1, max_length=1000)


class EventReceiptBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_ids: list[UUID] = Field(min_length=1, max_length=100)


class EndpointHeartbeat(BaseModel):
    """Minimal, non-secret Windows agent inventory heartbeat."""
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    platform: Literal["windows"]
    hostname: str = Field(min_length=1, max_length=253)
    os_version: str = Field(min_length=1, max_length=128)
    agent_version: str = Field(min_length=1, max_length=32, pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")

    @field_validator("hostname", "os_version")
    @classmethod
    def reject_control_characters(cls, value: str) -> str:
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("heartbeat values cannot contain control characters")
        return value


@dataclass(frozen=True)
class Detection:
    rule_id: str
    title: str
    severity: str
    source_ip: str | None
    target: str
    evidence: str
    observed_at: datetime
    source_type: str
    sensor_id: str
    actor_mac: str | None = None
    confidence: float = 0.5
    response_eligible: bool = False

    def as_record(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "target": self.target,
            "evidence": self.evidence,
            "observed_at": self.observed_at.isoformat(),
            "source_type": self.source_type,
            "sensor_id": self.sensor_id,
            "actor_mac": self.actor_mac,
            "confidence": self.confidence,
            "response_eligible": self.response_eligible,
        }
