from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

OPERATOR_ROLES = ("viewer", "analyst", "responder", "admin")


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _csv(name: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in os.getenv(name, "").split(",") if item.strip())


def _networks(values: tuple[str, ...], name: str) -> tuple[ipaddress._BaseNetwork, ...]:
    try:
        return tuple(ipaddress.ip_network(value, strict=False) for value in values)
    except ValueError as exc:
        raise ValueError(f"Invalid CIDR in {name}: {exc}") from exc


def packet_sensor_id(node_id: str, interface: str) -> str:
    """Stable canonical ID that is safe even for native Windows/BPF device paths."""
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", interface).strip("._-") or "interface"
    suffix = hashlib.sha256(interface.encode("utf-8")).hexdigest()[:8]
    return f"{node_id}:packet-{slug[:40]}-{suffix}"


def _sensor_tokens() -> dict[str, str]:
    raw = os.getenv("CW_SENSOR_TOKENS_JSON", "{}")
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("CW_SENSOR_TOKENS_JSON must be a JSON object") from exc
    if not isinstance(value, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in value.items()):
        raise ValueError("CW_SENSOR_TOKENS_JSON must map sensor IDs to string tokens")
    return value


def _sensor_source_types() -> dict[str, tuple[str, ...]]:
    raw = os.getenv("CW_SENSOR_SOURCE_TYPES_JSON", "{}")
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("CW_SENSOR_SOURCE_TYPES_JSON must be a JSON object") from exc
    if not isinstance(value, dict) or any(
        not isinstance(key, str) or not isinstance(sources, list)
        or any(not isinstance(source, str) for source in sources)
        for key, sources in value.items()
    ):
        raise ValueError("CW_SENSOR_SOURCE_TYPES_JSON must map sensor IDs to lists of source types")
    return {key: tuple(sources) for key, sources in value.items()}


def _operator_users() -> dict[str, dict[str, str]]:
    """Optional per-person operator accounts: {"alice": {"token": "...", "role": "analyst"}}."""
    raw = os.getenv("CW_USERS_JSON", "{}")
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("CW_USERS_JSON must be a JSON object") from exc
    if not isinstance(value, dict):
        raise ValueError("CW_USERS_JSON must map usernames to {token, role}")
    result: dict[str, dict[str, str]] = {}
    for username, entry in value.items():
        if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", username):
            raise ValueError("CW_USERS_JSON usernames must be 1-64 safe ASCII characters")
        if not isinstance(entry, dict) or not isinstance(entry.get("token"), str):
            raise ValueError(f"CW_USERS_JSON entry for {username} must contain a string token")
        role = entry.get("role", "viewer")
        if role not in OPERATOR_ROLES:
            raise ValueError(f"CW_USERS_JSON role for {username} must be one of {', '.join(OPERATOR_ROLES)}")
        result[username] = {"token": entry["token"], "role": role}
    return result


@dataclass(frozen=True)
class Settings:
    production: bool = field(default_factory=lambda: _bool("CW_PRODUCTION"))
    organization: str = field(default_factory=lambda: os.getenv("CW_ORGANIZATION", "Organization"))
    database: str = field(default_factory=lambda: os.getenv("CW_DATABASE", "./data/campuswatch.sqlite3"))
    node_id: str = field(default_factory=lambda: os.getenv("CW_NODE_ID", "sensor-node"))
    operator_token: str = field(default_factory=lambda: os.getenv("CW_OPERATOR_TOKEN", ""))
    operator_users: dict[str, dict[str, str]] = field(default_factory=_operator_users)
    auth_max_attempts: int = field(default_factory=lambda: int(os.getenv("CW_AUTH_MAX_ATTEMPTS", "5")))
    auth_window_seconds: int = field(default_factory=lambda: int(os.getenv("CW_AUTH_WINDOW_SECONDS", "300")))
    auth_lockout_seconds: int = field(default_factory=lambda: int(os.getenv("CW_AUTH_LOCKOUT_SECONDS", "300")))
    sensor_tokens: dict[str, str] = field(default_factory=_sensor_tokens)
    sensor_source_types: dict[str, tuple[str, ...]] = field(default_factory=_sensor_source_types)
    trusted_response_sensor_ids: tuple[str, ...] = field(default_factory=lambda: _csv("CW_TRUSTED_RESPONSE_SENSOR_IDS"))
    allowed_origins: tuple[str, ...] = field(default_factory=lambda: _csv("CW_ALLOWED_ORIGINS"))
    alert_webhook_url: str = field(default_factory=lambda: os.getenv("CW_ALERT_WEBHOOK_URL", ""))
    smtp_host: str = field(default_factory=lambda: os.getenv("CW_SMTP_HOST", ""))
    smtp_port: int = field(default_factory=lambda: int(os.getenv("CW_SMTP_PORT", "587")))
    smtp_user: str = field(default_factory=lambda: os.getenv("CW_SMTP_USER", ""))
    smtp_password: str = field(default_factory=lambda: os.getenv("CW_SMTP_PASSWORD", ""))
    email_from: str = field(default_factory=lambda: os.getenv("CW_EMAIL_FROM", ""))
    email_to: str = field(default_factory=lambda: os.getenv("CW_EMAIL_TO", ""))

    packet_interfaces: tuple[str, ...] = field(default_factory=lambda: _csv("CW_PACKET_INTERFACES"))
    wireless_interfaces: tuple[str, ...] = field(default_factory=lambda: _csv("CW_WIRELESS_INTERFACES"))
    packet_capture_enabled: bool = field(default_factory=lambda: _bool("CW_PACKET_CAPTURE_ENABLED"))
    packet_filter: str = field(default_factory=lambda: os.getenv("CW_PACKET_FILTER", "arp or tcp or udp port 53"))
    ssh_log_path: str = field(default_factory=lambda: os.getenv("CW_SSH_LOG_PATH", ""))
    ssh_cursor_path: str = field(default_factory=lambda: os.getenv("CW_SSH_CURSOR_PATH", "./data/campuswatch-ssh.cursor"))
    internal_cidrs: tuple[str, ...] = field(default_factory=lambda: _csv("CW_INTERNAL_CIDRS"))
    allowlist_cidrs: tuple[str, ...] = field(default_factory=lambda: _csv("CW_RESPONSE_ALLOWLIST_CIDRS"))
    approved_ap_macs: tuple[str, ...] = field(default_factory=lambda: _csv("CW_APPROVED_AP_MACS"))
    approved_aps: tuple[str, ...] = field(default_factory=lambda: _csv("CW_APPROVED_APS"))

    port_scan_threshold: int = field(default_factory=lambda: int(os.getenv("CW_PORT_SCAN_THRESHOLD", "15")))
    port_scan_window_seconds: int = field(default_factory=lambda: int(os.getenv("CW_PORT_SCAN_WINDOW_SECONDS", "3")))
    auth_failure_threshold: int = field(default_factory=lambda: int(os.getenv("CW_AUTH_FAILURE_THRESHOLD", "10")))
    auth_failure_window_seconds: int = field(default_factory=lambda: int(os.getenv("CW_AUTH_FAILURE_WINDOW_SECONDS", "60")))
    dns_payload_threshold_bytes: int = field(default_factory=lambda: int(os.getenv("CW_DNS_PAYLOAD_THRESHOLD_BYTES", "100")))
    dns_query_threshold_per_minute: int = field(default_factory=lambda: int(os.getenv("CW_DNS_QUERY_THRESHOLD_PER_MINUTE", "50")))
    exfil_threshold_bytes: int = field(default_factory=lambda: int(os.getenv("CW_EXFIL_THRESHOLD_BYTES", str(5 * 1024 * 1024))))
    state_capacity: int = field(default_factory=lambda: int(os.getenv("CW_DETECTOR_STATE_CAPACITY", "20000")))

    firewall_enabled: bool = field(default_factory=lambda: _bool("CW_FIREWALL_ENABLED"))
    firewall_dry_run: bool = field(default_factory=lambda: _bool("CW_FIREWALL_DRY_RUN", True))
    auto_block: bool = field(default_factory=lambda: _bool("CW_AUTO_BLOCK"))
    block_minutes: int = field(default_factory=lambda: int(os.getenv("CW_BLOCK_MINUTES", "10")))
    incident_retention_days: int = field(default_factory=lambda: int(os.getenv("CW_INCIDENT_RETENTION_DAYS", "180")))
    event_receipt_retention_hours: int = field(default_factory=lambda: int(os.getenv("CW_EVENT_RECEIPT_RETENTION_HOURS", "192")))
    max_batch_events: int = field(default_factory=lambda: int(os.getenv("CW_MAX_BATCH_EVENTS", "100")))
    max_request_bytes: int = field(default_factory=lambda: int(os.getenv("CW_MAX_REQUEST_BYTES", str(1024 * 1024))))
    sensor_queue_capacity: int = field(default_factory=lambda: int(os.getenv("CW_SENSOR_QUEUE_CAPACITY", "10000")))
    notification_queue_capacity: int = field(default_factory=lambda: int(os.getenv("CW_NOTIFICATION_QUEUE_CAPACITY", "1000")))
    websocket_ticket_ttl_seconds: int = 30

    @property
    def local_sensor_ids(self) -> set[str]:
        result = {f"{self.node_id}:ssh-auth-log"} if self.ssh_log_path else set()
        if self.packet_capture_enabled:
            result.update(packet_sensor_id(self.node_id, interface)
                          for interface in self.packet_interfaces + self.wireless_interfaces)
        return result

    def validate(self) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", self.node_id):
            raise ValueError("CW_NODE_ID must be 1–32 safe ASCII letters, digits, dots, underscores or hyphens")
        interfaces = self.packet_interfaces + self.wireless_interfaces
        if any(not interface or len(interface) > 256 or "\x00" in interface for interface in interfaces):
            raise ValueError("Capture interface names must be non-empty and at most 256 characters")
        if self.packet_capture_enabled and len(set(interfaces)) != len(interfaces):
            raise ValueError("Capture interface names must be unique across wired and wireless lists")
        minimum_operator_length = 32 if self.production else 16
        if len(self.operator_token) < minimum_operator_length:
            raise ValueError(f"CW_OPERATOR_TOKEN must contain at least {minimum_operator_length} characters")
        minimum_sensor_length = 32 if self.production else 16
        if any(len(token) < minimum_sensor_length for token in self.sensor_tokens.values()):
            raise ValueError(f"Every sensor token must contain at least {minimum_sensor_length} characters")
        if any(len(user["token"]) < minimum_operator_length for user in self.operator_users.values()):
            raise ValueError(f"Every CW_USERS_JSON token must contain at least {minimum_operator_length} characters")
        if len({user["token"] for user in self.operator_users.values()}) != len(self.operator_users):
            raise ValueError("Operator account tokens must be unique")
        if any(user["token"] == self.operator_token for user in self.operator_users.values()):
            raise ValueError("Operator account tokens must differ from the break-glass operator token")
        if not 1 <= self.auth_max_attempts <= 100 or not 1 <= self.auth_window_seconds <= 86_400 \
                or not 1 <= self.auth_lockout_seconds <= 86_400:
            raise ValueError("Authentication throttle settings are outside supported bounds")
        sensor_secrets = tuple(self.sensor_tokens.values())
        if len(set(sensor_secrets)) != len(sensor_secrets):
            raise ValueError("Sensor credentials must be unique; never share one token between sensors")
        if self.operator_token in sensor_secrets:
            raise ValueError("Operator and sensor credentials must be different")
        if set(sensor_secrets) & {user["token"] for user in self.operator_users.values()}:
            raise ValueError("Sensor and operator-account credentials must be different")
        if self.local_sensor_ids & set(self.sensor_tokens):
            raise ValueError("The local SSH sensor ID must not reuse a remote sensor token ID")
        known_sensor_ids = set(self.sensor_tokens) | self.local_sensor_ids
        if set(self.sensor_source_types) - known_sensor_ids:
            raise ValueError("Every source-type mapping must match a configured remote or local sensor ID")
        if set(self.sensor_tokens) - set(self.sensor_source_types):
            raise ValueError("Every configured remote sensor requires an explicit source-type mapping")
        if any(not sources or len(set(sources)) != len(sources)
               or any(not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", source) for source in sources)
               for sources in self.sensor_source_types.values()):
            raise ValueError("Each sensor source-type mapping must contain unique lowercase source identifiers")
        if self.auto_block and known_sensor_ids - set(self.sensor_source_types):
            raise ValueError("CW_AUTO_BLOCK requires explicit source-type mappings for every configured local sensor")
        if not self.organization.strip() or len(self.organization) > 120:
            raise ValueError("CW_ORGANIZATION must contain 1–120 non-whitespace characters")
        if self.packet_capture_enabled and not (self.packet_interfaces or self.wireless_interfaces):
            raise ValueError("CW_PACKET_CAPTURE_ENABLED requires a wired or wireless interface")
        if not 1 <= self.port_scan_threshold <= 4096 or not 1 <= self.port_scan_window_seconds <= 300:
            raise ValueError("Port-scan threshold/window is outside supported bounds")
        if not 1 <= self.auth_failure_threshold <= 10000 or not 1 <= self.auth_failure_window_seconds <= 3600:
            raise ValueError("Authentication threshold/window is outside supported bounds")
        if not 1 <= self.block_minutes <= 1440:
            raise ValueError("CW_BLOCK_MINUTES must be between 1 and 1440")
        if not 1024 <= self.state_capacity <= 1_000_000:
            raise ValueError("CW_DETECTOR_STATE_CAPACITY must be between 1024 and 1000000")
        if not 1 <= self.max_batch_events <= 1000 or not 4096 <= self.max_request_bytes <= 16 * 1024 * 1024:
            raise ValueError("Event batch/request limits are outside supported bounds")
        if not 100 <= self.sensor_queue_capacity <= 1_000_000:
            raise ValueError("CW_SENSOR_QUEUE_CAPACITY must be between 100 and 1000000")
        if not 10 <= self.notification_queue_capacity <= 100_000:
            raise ValueError("CW_NOTIFICATION_QUEUE_CAPACITY must be between 10 and 100000")
        if self.event_receipt_retention_hours < 192:
            raise ValueError("CW_EVENT_RECEIPT_RETENTION_HOURS must cover the 7-day event-age window plus retry margin (minimum 192)")
        _networks(self.internal_cidrs, "CW_INTERNAL_CIDRS")
        _networks(self.allowlist_cidrs, "CW_RESPONSE_ALLOWLIST_CIDRS")
        if self.auto_block and (not self.firewall_enabled or self.firewall_dry_run):
            raise ValueError("CW_AUTO_BLOCK requires CW_FIREWALL_ENABLED=true and CW_FIREWALL_DRY_RUN=false")
        if self.firewall_enabled and not self.firewall_dry_run and not self.allowlist_cidrs:
            raise ValueError("Live firewall actions require an explicit CW_RESPONSE_ALLOWLIST_CIDRS safety boundary")
        if self.auto_block and not self.trusted_response_sensor_ids:
            raise ValueError("CW_AUTO_BLOCK requires an explicit trusted sensor allowlist")
        if set(self.trusted_response_sensor_ids) - known_sensor_ids:
            raise ValueError("Every trusted response sensor ID must be a configured remote or local sensor")
        if self.auto_block and any(
            not ({"identity", "identity-agent"} & set(self.sensor_source_types.get(sensor_id, ())))
            for sensor_id in self.trusted_response_sensor_ids
        ):
            raise ValueError("Every trusted response sensor must be bound to an identity source type")
        if self.production:
            if not self.sensor_tokens:
                raise ValueError("Production requires per-sensor credentials in CW_SENSOR_TOKENS_JSON")
            if not self.database or self.database == ":memory:":
                raise ValueError("Production requires a durable database path")
            if self.allowed_origins and any(not origin.startswith("https://") for origin in self.allowed_origins):
                raise ValueError("Production dashboard origins must use HTTPS")
            if self.alert_webhook_url and not self.alert_webhook_url.startswith("https://"):
                raise ValueError("Production alert webhook must use HTTPS")
        if self.database != ":memory:":
            Path(self.database).expanduser().parent.mkdir(parents=True, exist_ok=True)

    @property
    def internal_networks(self) -> tuple[ipaddress._BaseNetwork, ...]:
        return _networks(self.internal_cidrs, "CW_INTERNAL_CIDRS")

    @property
    def response_allowlist(self) -> tuple[ipaddress._BaseNetwork, ...]:
        return _networks(self.allowlist_cidrs, "CW_RESPONSE_ALLOWLIST_CIDRS")


settings = Settings()
