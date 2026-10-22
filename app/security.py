from __future__ import annotations

import hmac
import secrets
import threading
import time
from collections import OrderedDict

from fastapi import HTTPException

from .config import Settings


class Security:
    def __init__(self, settings: Settings):
        self.settings = settings
        self._tickets: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def _bearer(header: str | None) -> str:
        if not header or not header.startswith("Bearer "):
            return ""
        return header[7:].strip()

    def require_operator(self, authorization: str | None) -> None:
        expected = self.settings.operator_token
        supplied = self._bearer(authorization)
        if not expected:
            raise HTTPException(503, "Operator authentication is not configured")
        if not supplied or not hmac.compare_digest(supplied, expected):
            raise HTTPException(401, "Valid operator bearer token required", headers={"WWW-Authenticate": "Bearer"})

    def require_sensor(self, sensor_id: str | None, authorization: str | None) -> str:
        if not sensor_id or sensor_id not in self.settings.sensor_tokens:
            raise HTTPException(401, "Unknown telemetry sensor")
        expected = self.settings.sensor_tokens[sensor_id]
        supplied = self._bearer(authorization)
        if not hmac.compare_digest(supplied, expected):
            raise HTTPException(401, "Invalid sensor credentials", headers={"WWW-Authenticate": "Bearer"})
        return sensor_id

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
