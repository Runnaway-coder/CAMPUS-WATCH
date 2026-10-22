from __future__ import annotations

import hmac
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass

from fastapi import HTTPException

from .config import Settings

# Capability model. Roles are cumulative and enforced server-side; the browser only mirrors them.
_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"read"}),
    "analyst": frozenset({"read", "triage", "suppress"}),
    "responder": frozenset({"read", "triage", "suppress", "respond"}),
    "admin": frozenset({"read", "triage", "suppress", "respond", "admin"}),
}


@dataclass(frozen=True)
class Identity:
    username: str
    role: str
    source: str = "account"

    def can(self, permission: str) -> bool:
        return permission in _ROLE_PERMISSIONS.get(self.role, frozenset())

    def permissions(self) -> list[str]:
        return sorted(_ROLE_PERMISSIONS.get(self.role, frozenset()))


class Security:
    """Operator identity resolution, one-use WebSocket tickets and login throttling."""

    MAX_TRACKED_ADDRESSES = 10_000

    def __init__(self, settings: Settings):
        self.settings = settings
        self._tickets: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()
        self._attempts: OrderedDict[str, list[float]] = OrderedDict()
        self._lockouts: OrderedDict[str, float] = OrderedDict()

    @staticmethod
    def _bearer(header: str | None) -> str:
        if not header or not header.startswith("Bearer "):
            return ""
        return header[7:].strip()

    def _match(self, supplied: str) -> Identity | None:
        """Constant-time comparison against the break-glass token and every account token."""
        if not supplied:
            return None
        matched: Identity | None = None
        if self.settings.operator_token:
            if hmac.compare_digest(supplied, self.settings.operator_token):
                matched = Identity(username="break-glass", role="admin", source="operator-token")
        for username, user in self.settings.operator_users.items():
            if hmac.compare_digest(supplied, user["token"]):
                matched = Identity(username=username, role=user["role"], source="account")
        return matched

    def require_operator(self, authorization: str | None) -> Identity:
        if not self.settings.operator_token and not self.settings.operator_users:
            raise HTTPException(503, "Operator authentication is not configured")
        identity = self._match(self._bearer(authorization))
        if identity is None:
            raise HTTPException(401, "Valid operator bearer token required",
                                headers={"WWW-Authenticate": "Bearer"})
        return identity

    def require_sensor(self, sensor_id: str | None, authorization: str | None) -> str:
        if not sensor_id or sensor_id not in self.settings.sensor_tokens:
            raise HTTPException(401, "Unknown telemetry sensor")
        expected = self.settings.sensor_tokens[sensor_id]
        supplied = self._bearer(authorization)
        if not hmac.compare_digest(supplied, expected):
            raise HTTPException(401, "Invalid sensor credentials", headers={"WWW-Authenticate": "Bearer"})
        return sensor_id

    # --- Login throttling -------------------------------------------------

    def check_auth_allowed(self, address: str) -> None:
        now = time.monotonic()
        with self._lock:
            locked_until = self._lockouts.get(address, 0.0)
            if locked_until > now:
                retry_after = max(1, int(locked_until - now))
                raise HTTPException(429, f"Too many failed sign-in attempts; retry in {retry_after}s",
                                    headers={"Retry-After": str(retry_after)})
            if locked_until:
                self._lockouts.pop(address, None)

    def record_auth_failure(self, address: str) -> None:
        now = time.monotonic()
        cutoff = now - self.settings.auth_window_seconds
        with self._lock:
            attempts = [stamp for stamp in self._attempts.get(address, ()) if stamp >= cutoff]
            attempts.append(now)
            self._attempts[address] = attempts
            self._attempts.move_to_end(address)
            if len(attempts) >= self.settings.auth_max_attempts:
                self._lockouts[address] = now + self.settings.auth_lockout_seconds
                self._attempts.pop(address, None)
            while len(self._attempts) > self.MAX_TRACKED_ADDRESSES:
                self._attempts.popitem(last=False)
            while len(self._lockouts) > self.MAX_TRACKED_ADDRESSES:
                self._lockouts.popitem(last=False)

    def clear_auth_failures(self, address: str) -> None:
        with self._lock:
            self._attempts.pop(address, None)

    # --- WebSocket tickets ------------------------------------------------

    def issue_ws_ticket(self) -> str:
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            if len(self._tickets) >= 1000:
                raise HTTPException(429, "Too many pending WebSocket tickets")
            ticket = secrets.token_urlsafe(32)
            self._tickets[ticket] = now + self.settings.websocket_ticket_ttl_seconds
            return ticket

    def consume_ws_ticket(self, ticket: str | None) -> bool:
        if not ticket or len(ticket) > 128:
            return False
        now = time.monotonic()
        with self._lock:
            expiry = self._tickets.pop(ticket, None)
            self._prune(now)
        return expiry is not None and expiry >= now

    def _prune(self, now: float) -> None:
        for key, expiry in list(self._tickets.items()):
            if expiry < now:
                self._tickets.pop(key, None)
            else:
                break
