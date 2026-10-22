from __future__ import annotations

import asyncio
import base64
import binascii
import ipaddress
import math
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from uuid import UUID

from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from .config import Settings, packet_sensor_id
from .config import settings as default_settings
from .database import Database
from .detection import DetectorEngine
from .events import Detection, EndpointHeartbeat, EventBatch, EventReceiptBatch
from .firewall import FirewallAdapter
from .middleware import RequestBodySizeLimit
from .mitre import technique_for
from .notifiers import NotifierHub
from .pipeline import EventPipeline
from .security import Identity, Security
from .sensors import PacketCaptureSensor, SSHAuthLogSensor


class SuppressionRequest(BaseModel):
    rule_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.:\-*]+$")
    match_field: Literal["source_ip", "target", "sensor_id", "actor_mac"]
    match_value: str = Field(min_length=1, max_length=253)
    reason: str = Field(min_length=1, max_length=500)
    duration_minutes: int | None = Field(default=None, ge=1, le=525_600)


class IdentityRequest(BaseModel):
    owner: str = Field(default="", max_length=120)
    asset: str = Field(default="", max_length=120)
    location: str = Field(default="", max_length=120)


def create_app(config: Settings | None = None) -> FastAPI:
    cfg = config or default_settings
    db = Database(cfg.database)
    detector = DetectorEngine(cfg)
    security = Security(cfg)
    firewall = FirewallAdapter(cfg)
    notifier = NotifierHub(cfg)
    clients: set[WebSocket] = set()
    clients_lock = asyncio.Lock()
    firewall_action_lock = asyncio.Lock()
    client_send_locks: dict[WebSocket, asyncio.Lock] = {}
    max_websocket_clients = 100
    sensor_workers: list[object] = []
    notification_workers: list[asyncio.Task] = []
    notification_queue: asyncio.Queue | None = None
    event_loop: asyncio.AbstractEventLoop | None = None
    pipeline: EventPipeline | None = None
    firewall_state = {"state": "disabled", "detail": "Enforcement is disabled by configuration"}
    suppression_audit_markers: dict[int, float] = {}

    async def broadcast(message: dict) -> None:
        snapshot = tuple(clients)

        async def send_to(client: WebSocket):
            lock = client_send_locks.get(client)
            if lock is None:
                return
            async with lock:
                await asyncio.wait_for(client.send_json(message), timeout=2.0)

        results = await asyncio.gather(*(send_to(client) for client in snapshot), return_exceptions=True)
        for client, result in zip(snapshot, results):
            if isinstance(result, BaseException):
                clients.discard(client)
                client_send_locks.pop(client, None)

    async def notification_worker() -> None:
        assert notification_queue is not None
        while True:
            incident = await notification_queue.get()
            try:
                results = await notifier.send(incident)
                for result in results:
                    await asyncio.to_thread(db.log_audit, incident["id"],
                        f"Notification {result['channel']}: {'delivered' if result['delivered'] else 'failed'} ({result['detail']})",
                        "notification-service")
            except Exception as exc:
                print(f"CampusWatch notification worker failed ({type(exc).__name__})")
            finally:
                notification_queue.task_done()

    async def apply_firewall_action(incident_id: int, operation: str, address: str, actor: str,
                                    timeout_seconds: int | None = None,
                                    action_expires_at: str | None = None,
                                    *, lock_held: bool = False):
        async def apply_locked():
            nonlocal action_expires_at, timeout_seconds
            current = await asyncio.to_thread(db.get_incident, incident_id)
            expected = f"PENDING|{operation}|{address}|{actor}"
            if current["action"] != expected:
                return None, current, False
            if operation == "block":
                now = datetime.now(timezone.utc)
                superseded = await asyncio.to_thread(db.cancel_pending_ip_unblocks, address)
                for related in superseded:
                    await broadcast({"type": "incident.updated", "incident": related})
                if not action_expires_at:
                    action_expires_at = (now + timedelta(minutes=cfg.block_minutes)).isoformat()
                    await asyncio.to_thread(db.update_incident, incident_id,
                        action=expected, action_expires_at=action_expires_at, actor=actor)
                try:
                    expiry = datetime.fromisoformat(action_expires_at)
                    if expiry.tzinfo is None:
                        raise ValueError("timezone required")
                    latest_expiry = await asyncio.to_thread(
                        db.latest_firewall_block_expiry, address, now.isoformat())
                    if latest_expiry:
                        latest = datetime.fromisoformat(latest_expiry)
                        if latest.tzinfo is None:
                            raise ValueError("timezone required")
                        if latest.astimezone(timezone.utc) > expiry.astimezone(timezone.utc):
                            expiry = latest.astimezone(timezone.utc)
                            action_expires_at = expiry.isoformat()
                            await asyncio.to_thread(db.update_incident, incident_id,
                                action=expected, action_expires_at=action_expires_at, actor=actor)
                    remaining = math.floor((expiry.astimezone(timezone.utc) - now).total_seconds())
                except ValueError:
                    updated = await asyncio.to_thread(db.update_incident, incident_id,
                        action="FAILED: invalid persisted firewall-block expiration", action_operation="",
                        action_actor=actor, action_expires_at=None, actor=actor)
                    return None, updated, True
                if remaining <= 0 or (timeout_seconds is not None and timeout_seconds <= 0):
                    updated = await asyncio.to_thread(db.update_incident, incident_id,
                        action="EXPIRED: firewall intent lifetime elapsed before application", action_operation="",
                        action_actor=actor, action_expires_at=None, actor=actor)
                    return None, updated, True
                timeout_seconds = remaining if timeout_seconds is None else min(timeout_seconds, remaining)
            method = firewall.block if operation == "block" else firewall.unblock
            try:
                if operation == "block" and timeout_seconds is not None:
                    result = await asyncio.to_thread(method, address, timeout_seconds)
                else:
                    result = await asyncio.to_thread(method, address)
            except ValueError as exc:
                updated = await asyncio.to_thread(db.update_incident, incident_id,
                    action=f"REJECTED: {exc}", action_operation="", action_actor=actor,
                    action_expires_at=None, actor=actor)
                return None, updated, True
            expiry = None
            if operation == "block" and result.state == "APPLIED" and cfg.firewall_enabled and not cfg.firewall_dry_run:
                ttl = timeout_seconds if timeout_seconds is not None else cfg.block_minutes * 60
                expiry = action_expires_at or (datetime.now(timezone.utc) + timedelta(seconds=ttl)).isoformat()
            updated = await asyncio.to_thread(db.update_incident, incident_id,
                action=f"{result.state}: {result.action}",
                action_operation=operation if result.state == "APPLIED" else "",
                action_actor=actor, action_expires_at=expiry, actor=actor)
            return result, updated, True

        if lock_held:
            result, updated, should_broadcast = await apply_locked()
        else:
            async with firewall_action_lock:
                result, updated, should_broadcast = await apply_locked()
        if should_broadcast:
            await broadcast({"type": "incident.updated", "incident": updated})
        return result, updated

    async def replace_pending_action(incident_id: int, expected: str, replacement: str) -> None:
        async with firewall_action_lock:
            current = await asyncio.to_thread(db.get_incident, incident_id)
            if current["action"] == expected:
                await asyncio.to_thread(db.update_incident, incident_id, action=replacement,
                                        actor="response-reconciler")

    async def reconcile_pending_actions() -> None:
        pending = await asyncio.to_thread(db.pending_response_actions)
        for incident in pending:
            action = incident["action"]
            parts = action.split("|", 3)
            if len(parts) != 4 or parts[0] != "PENDING" or parts[1] not in {"block", "unblock"}:
                await replace_pending_action(incident["id"], action,
                                             "FAILED: invalid persisted network-action intent")
                continue
            _, operation, address, actor = parts
            if actor == "automatic-response" and not cfg.auto_block:
                await replace_pending_action(incident["id"], action,
                                             "CANCELLED: automatic response disabled at recovery")
                continue
            timeout_seconds = None
            action_expires_at = incident.get("action_expires_at")
            if operation == "block" and action_expires_at:
                try:
                    timeout_seconds = math.ceil((datetime.fromisoformat(action_expires_at)
                                                 - datetime.now(timezone.utc)).total_seconds())
                except ValueError:
                    await replace_pending_action(incident["id"], action,
                                                 "FAILED: invalid persisted firewall-block expiration")
                    continue
                if timeout_seconds <= 0:
                    await replace_pending_action(incident["id"], action,
                                                 "EXPIRED: firewall intent lifetime elapsed before application")
                    continue
            try:
                await apply_firewall_action(incident["id"], operation, address, actor,
                                            timeout_seconds, action_expires_at)
            except Exception as exc:
                # Keep the durable intent pending: an external change may have succeeded before a DB failure.
                print(f"CampusWatch network-action reconciliation pending ({type(exc).__name__})")

    async def reconcile_active_blocks(*, fail_closed: bool = False) -> None:
        now = datetime.now(timezone.utc)
        expired = await asyncio.to_thread(db.expired_firewall_blocks, now.isoformat())
        for incident in expired:
            async with firewall_action_lock:
                current = await asyncio.to_thread(db.get_incident, incident["id"])
                if (current["action_operation"] == "block" and current["action"].startswith("APPLIED:")
                        and current["action_expires_at"] and current["action_expires_at"] <= now.isoformat()):
                    await asyncio.to_thread(db.update_incident, incident["id"],
                        action="EXPIRED: temporary firewall block lifetime elapsed", action_operation="",
                        action_actor="response-reconciler", action_expires_at=None, actor="response-reconciler")

        active = await asyncio.to_thread(db.active_firewall_blocks, now.isoformat())
        if not active:
            return
        if not cfg.firewall_enabled or cfg.firewall_dry_run:
            for incident in active:
                async with firewall_action_lock:
                    current = await asyncio.to_thread(db.get_incident, incident["id"])
                    if current["action_operation"] == "block" and current["action"].startswith("APPLIED:"):
                        await asyncio.to_thread(db.update_incident, incident["id"],
                            action="CANCELLED: live enforcement is disabled; prior block is not restored",
                            action_operation="", action_actor="response-reconciler", action_expires_at=None,
                            actor="response-reconciler")
            return

        addresses = {incident["source_ip"] for incident in active}

        failures = 0
        for address in addresses:
            try:
                restored = None
                async with firewall_action_lock:
                    incident = await asyncio.to_thread(
                        db.latest_active_firewall_block, address, datetime.now(timezone.utc).isoformat())
                    if not incident:
                        continue
                    expires = datetime.fromisoformat(incident["action_expires_at"])
                    remaining = math.floor((expires - datetime.now(timezone.utc)).total_seconds())
                    if remaining <= 0:
                        await asyncio.to_thread(db.update_incident, incident["id"],
                            action="EXPIRED: temporary firewall block lifetime elapsed", action_operation="",
                            action_actor="response-reconciler", action_expires_at=None,
                            actor="response-reconciler")
                        continue
                    result = await asyncio.to_thread(firewall.block, address, remaining)
                    if result.state != "APPLIED":
                        # The table itself may have been flushed; recreate only the verified
                        # CampusWatch ruleset, then retry with the original remaining lifetime.
                        init = await asyncio.to_thread(firewall.initialize)
                        if init.state == "APPLIED":
                            remaining = math.floor((expires - datetime.now(timezone.utc)).total_seconds())
                            if remaining > 0:
                                result = await asyncio.to_thread(firewall.block, address, remaining)
                    if result.state != "APPLIED":
                        failures += 1
                        print(f"CampusWatch active firewall block could not be verified/restored ({result.state})")
                        continue
                    if "already present" not in result.action:
                        restored = await asyncio.to_thread(db.update_incident, incident["id"],
                            action=f"APPLIED: Restored live block until {expires.isoformat()}",
                            action_operation="block", action_actor=incident.get("action_actor") or "response-reconciler",
                            action_expires_at=incident["action_expires_at"], actor="response-reconciler")
                if restored is not None:
                    await broadcast({"type": "incident.updated", "incident": restored})
            except Exception as exc:
                failures += 1
                print(f"CampusWatch active firewall reconciliation failed ({type(exc).__name__})")

        if failures:
            firewall_state.update(state="degraded", detail=f"{failures} active firewall block(s) could not be verified/restored")
            if fail_closed:
                raise RuntimeError(f"Could not verify or restore {failures} active firewall block(s)")
        else:
            firewall_state.update(state="applied", detail="Live nftables ruleset verified; active temporary blocks restored")

    async def response_reconciliation_worker() -> None:
        while True:
            try:
                await reconcile_pending_actions()
                await reconcile_active_blocks()
            except Exception as exc:
                print(f"CampusWatch response reconciliation failed ({type(exc).__name__})")
            await asyncio.sleep(30)

    async def retention_worker() -> None:
        while True:
            try:
                deleted = await asyncio.to_thread(db.enforce_retention,
                    cfg.incident_retention_days, cfg.event_receipt_retention_hours)
                if any(deleted.values()):
                    print(f"CampusWatch retention cleanup completed: {deleted}")
            except Exception as exc:
                print(f"CampusWatch retention cleanup failed ({type(exc).__name__})")
            await asyncio.sleep(900)

    async def on_detection(detection: Detection, event_id: str) -> dict | None:
        suppression = await asyncio.to_thread(db.suppression_for, detection)
        if suppression is not None:
            now_mono = time.monotonic()
            if now_mono - suppression_audit_markers.get(suppression["id"], 0.0) >= 60:
                suppression_audit_markers[suppression["id"]] = now_mono
                await asyncio.to_thread(db.log_audit, None,
                    f"Detection suppressed: rule={detection.rule_id} "
                    f"entity={detection.source_ip or detection.target or detection.sensor_id} "
                    f"suppression={suppression['id']} ({suppression['reason'][:120]})", "detection-engine")
                if len(suppression_audit_markers) > 5000:
                    suppression_audit_markers.clear()
            return None
        response_candidate = (cfg.auto_block and detection.response_eligible and detection.source_ip
                              and detection.severity in {"HIGH", "CRITICAL"})
        initial_action = (f"PENDING|block|{detection.source_ip}|automatic-response"
                          if response_candidate else "Observed")
        initial_expiry = ((datetime.now(timezone.utc) + timedelta(minutes=cfg.block_minutes)).isoformat()
                          if response_candidate else None)
        incident = await asyncio.to_thread(db.create_incident, detection, event_id, initial_action, initial_expiry)
        created = incident.pop("_created", True)
        if created:
            await broadcast({"type": "incident.created", "incident": incident})
        if created and notification_queue is not None:
            try:
                notification_queue.put_nowait(incident)
            except asyncio.QueueFull:
                await asyncio.to_thread(db.log_audit, incident["id"],
                    "Notification queue full; delivery was not scheduled", "notification-service")
        if incident["action"].startswith("PENDING|"):
            await reconcile_pending_actions()
            incident = await asyncio.to_thread(db.get_incident, incident["id"])
        return incident

    def from_sensor(detection: Detection, event_id: str) -> None:
        if event_loop is None or not event_loop.is_running():
            raise RuntimeError("API event loop is not available")
        future = asyncio.run_coroutine_threadsafe(on_detection(detection, event_id), event_loop)
        future.result(timeout=30)

    def on_processing_failure(event, error: Exception) -> None:
        for sensor in tuple(sensor_workers):
            if getattr(sensor, "sensor_id", None) == event.sensor_id:
                sensor.processing_failed(error)

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        nonlocal event_loop, pipeline, firewall_state, notification_queue
        cfg.validate()
        db.initialize()
        event_loop = asyncio.get_running_loop()
        notification_queue = asyncio.Queue(maxsize=cfg.notification_queue_capacity)
        notification_workers.extend(asyncio.create_task(notification_worker(), name=f"notification-worker-{i}")
                                    for i in range(2))
        pipeline = EventPipeline(db, detector, from_sensor, capacity=cfg.sensor_queue_capacity,
                                 on_processing_failure=on_processing_failure)
        pipeline.start()
        try:
            fw_result = await asyncio.to_thread(firewall.initialize)
            firewall_state = {"state": fw_result.state.lower(), "detail": fw_result.action}
            if cfg.firewall_enabled and not cfg.firewall_dry_run and fw_result.state != "APPLIED":
                raise RuntimeError(f"Configured live firewall did not initialize: {fw_result.action}")
            await reconcile_active_blocks(fail_closed=True)
            if cfg.packet_capture_enabled:
                interface_filters = {interface: cfg.packet_filter for interface in cfg.packet_interfaces}
                interface_filters.update({interface: "" for interface in cfg.wireless_interfaces})
                for interface, packet_filter in interface_filters.items():
                    sensor = PacketCaptureSensor(packet_sensor_id(cfg.node_id, interface), interface,
                                                 packet_filter, pipeline.submit)
                    sensor_workers.append(sensor)
                    sensor.start()
            if cfg.ssh_log_path:
                sensor = SSHAuthLogSensor(f"{cfg.node_id}:ssh-auth-log", cfg.ssh_log_path, pipeline.submit_and_wait,
                                          cfg.ssh_cursor_path)
                sensor_workers.append(sensor)
                sensor.start()
            application.state.database = db
            application.state.security = security
            application.state.pipeline = pipeline
            application.state.sensors = sensor_workers
            await reconcile_pending_actions()
            maintenance_task = asyncio.create_task(retention_worker(), name="retention-worker")
            response_task = asyncio.create_task(response_reconciliation_worker(), name="response-reconciler")
            yield
        finally:
            if "maintenance_task" in locals():
                maintenance_task.cancel()
                await asyncio.gather(maintenance_task, return_exceptions=True)
            if "response_task" in locals():
                response_task.cancel()
                await asyncio.gather(response_task, return_exceptions=True)
            for worker in reversed(sensor_workers):
                try:
                    worker.stop()
                except Exception as exc:
                    print(f"CampusWatch sensor shutdown failed ({type(exc).__name__})")
            sensor_workers.clear()
            if pipeline:
                try:
                    await asyncio.to_thread(pipeline.stop, 95.0)
                except Exception as exc:
                    print(f"CampusWatch pipeline shutdown did not drain ({type(exc).__name__}); continuing cleanup")
            if notification_queue:
                try:
                    await asyncio.wait_for(notification_queue.join(), timeout=10)
                except asyncio.TimeoutError:
                    pass
            for task in notification_workers:
                task.cancel()
            if notification_workers:
                await asyncio.gather(*notification_workers, return_exceptions=True)
            notification_workers.clear()
            notification_queue = None
            clients.clear()
            event_loop = None
            db.close()

    app = FastAPI(title="CampusWatch Enterprise Telemetry", version="1.1.0", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None,
                  telemetry={"auto_configure": False})
    app.state.database = db
    app.state.security = security
    app.state.pipeline = None
    app.state.sensors = sensor_workers

    if cfg.allowed_origins:
        app.add_middleware(CORSMiddleware, allow_origins=list(cfg.allowed_origins), allow_credentials=False,
                           allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type", "X-Sensor-ID"],
                           expose_headers=["X-Total-Count", "X-Has-More", "X-Next-Cursor"])
    app.add_middleware(RequestBodySizeLimit, max_body_bytes=cfg.max_request_bytes)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        length = request.headers.get("content-length")
        if length:
            try:
                if int(length) > cfg.max_request_bytes:
                    return JSONResponse({"detail": "Request body exceeds configured limit"}, status_code=413)
            except ValueError:
                return JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self' ws: wss:; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "no-cache"
        if "server" in response.headers:
            del response.headers["server"]
        return response

    @app.middleware("http")
    async def bounded_access_log(request: Request, call_next):
        response = await call_next(request)
        print(f"CampusWatch access method={request.method} path={request.url.path} status={response.status_code}")
        return response

    def operator(authorization: str | None = Header(default=None)) -> Identity:
        return security.require_operator(authorization)

    def permit(identity: Identity, permission: str) -> None:
        if not identity.can(permission):
            raise HTTPException(403, f"Role '{identity.role}' is not permitted to {permission}")

    def enrich_incidents(payload):
        """Attach campus identity context and conservative ATT&CK mapping at read time."""
        items = [payload] if isinstance(payload, dict) else payload
        db.attach_identities(payload)
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    item["mitre"] = technique_for(item.get("rule_id"))
        return payload

    @app.get("/", include_in_schema=False)
    async def dashboard():
        return FileResponse(Path(__file__).with_name("web") / "index.html")

    @app.get("/assets/{name}", include_in_schema=False)
    async def web_asset(name: str):
        if name not in {"app.js", "styles.css"}:
            raise HTTPException(404, "Asset not found")
        return FileResponse(Path(__file__).with_name("web") / name)

    @app.get("/healthz")
    async def healthz():
        return {"status": "ok"}

    @app.get("/api/health")
    async def health(_: Identity = Depends(operator)):
        current = pipeline.health() if pipeline else {"state": "stopped"}
        sensors = [worker.health() for worker in sensor_workers]
        endpoint_sensor_ids = tuple(
            sensor_id for sensor_id in cfg.sensor_tokens
            if "endpoint-agent" in cfg.sensor_source_types.get(sensor_id, ())
        )
        endpoint_counts = await asyncio.to_thread(db.endpoint_health_counts, endpoint_sensor_ids)
        endpoint_agents_expected = len(endpoint_sensor_ids)
        configured_sources = len(sensor_workers) + len(cfg.sensor_tokens)
        source_summary = {"configured": configured_sources,
                          "endpoint_agents_expected": endpoint_agents_expected,
                          "endpoint_devices_enrolled": endpoint_counts["enrolled"],
                          "endpoint_devices_online": endpoint_counts["online"]}
        components_healthy = current["state"] == "running" and all(
            sensor["state"] == "running" for sensor in sensors
        )
        endpoint_coverage_healthy = (
            endpoint_agents_expected == 0 or endpoint_counts["online"] >= endpoint_agents_expected
        )
        status = ("degraded" if not components_healthy or not endpoint_coverage_healthy else
                  "no-source" if configured_sources == 0 else "ok")
        return {"status": status, "source_summary": source_summary,
                "organization": cfg.organization, "node_id": cfg.node_id, "pipeline": current,
                "sensors": sensors, "firewall": firewall_state, "notifications": notifier.inventory(),
                "notification_queue_depth": notification_queue.qsize() if notification_queue else 0}

    @app.post("/api/auth/verify")
    async def verify(request: Request, authorization: str | None = Header(default=None)):
        address = request.client.host if request.client else "unknown"
        security.check_auth_allowed(address)
        try:
            identity = security.require_operator(authorization)
        except HTTPException:
            security.record_auth_failure(address)
            raise
        security.clear_auth_failures(address)
        return {"status": "authorized", "username": identity.username, "role": identity.role,
                "permissions": identity.permissions(), "organization": cfg.organization}

    @app.get("/api/suppressions")
    async def suppressions(_: Identity = Depends(operator)):
        return {"suppressions": await asyncio.to_thread(db.list_suppressions)}

    @app.post("/api/suppressions")
    async def create_suppression(body: SuppressionRequest, identity: Identity = Depends(operator)):
        permit(identity, "suppress")
        value = body.match_value.strip()
        if body.match_field in {"source_ip", "target"}:
            try:
                value = str(ipaddress.ip_address(value))
            except ValueError:
                raise HTTPException(422, "match_value must be a valid IPv4 or IPv6 address for this field")
        expires_at = None
        if body.duration_minutes is not None:
            expires_at = (datetime.now(timezone.utc) + timedelta(minutes=body.duration_minutes)).isoformat()
        suppression = await asyncio.to_thread(
            db.add_suppression, body.rule_id, body.match_field, value, body.reason.strip(),
            identity.username, expires_at)
        return {"suppression": suppression}

    @app.delete("/api/suppressions/{suppression_id}")
    async def delete_suppression(suppression_id: int, identity: Identity = Depends(operator)):
        permit(identity, "suppress")
        if not await asyncio.to_thread(db.remove_suppression, suppression_id, identity.username):
            raise HTTPException(404, "Suppression not found")
        return {"deleted": suppression_id}

    @app.get("/api/identity")
    async def identity_map(_: Identity = Depends(operator)):
        return {"entries": await asyncio.to_thread(db.list_asset_identity)}

    @app.put("/api/identity/{address}")
    async def set_identity(address: str, body: IdentityRequest, identity: Identity = Depends(operator)):
        permit(identity, "admin")
        try:
            normalized = str(ipaddress.ip_address(address))
        except ValueError:
            raise HTTPException(422, "A valid IPv4 or IPv6 address is required")
        entry = await asyncio.to_thread(db.set_asset_identity, normalized, body.owner.strip(),
                                        body.asset.strip(), body.location.strip(), identity.username)
        return {"entry": entry}

    @app.delete("/api/identity/{address}")
    async def delete_identity(address: str, identity: Identity = Depends(operator)):
        permit(identity, "admin")
        try:
            normalized = str(ipaddress.ip_address(address))
        except ValueError:
            raise HTTPException(422, "A valid IPv4 or IPv6 address is required")
        if not await asyncio.to_thread(db.remove_asset_identity, normalized, identity.username):
            raise HTTPException(404, "Identity mapping not found")
        return {"deleted": normalized}

    @app.post("/api/ws-ticket")
    async def ws_ticket(_: Identity = Depends(operator)):
        return {"ticket": security.issue_ws_ticket(), "expires_in": cfg.websocket_ticket_ttl_seconds}

    @app.get("/api/stats")
    async def stats(_: Identity = Depends(operator)):
        return await asyncio.to_thread(db.stats)

    @app.get("/api/devices")
    async def endpoint_devices(limit: int = Query(50, ge=1, le=200),
                               cursor: str | None = Query(default=None, max_length=512),
                               _: Identity = Depends(operator)):
        after_first_seen = after_sensor_id = None
        if cursor:
            try:
                padded_cursor = cursor + "=" * (-len(cursor) % 4)
                decoded = base64.b64decode(padded_cursor, altchars=b"-_", validate=True).decode("utf-8")
                after_first_seen, after_sensor_id = decoded.split("\0", 1)
                cursor_time = datetime.fromisoformat(after_first_seen)
                if cursor_time.tzinfo is None or not after_sensor_id or len(after_sensor_id) > 96:
                    raise ValueError("invalid cursor fields")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                raise HTTPException(status_code=400, detail="Invalid endpoint inventory cursor") from None
        devices = await asyncio.to_thread(db.list_endpoint_devices, limit + 1,
                                          after_first_seen, after_sensor_id)
        has_more = len(devices) > limit
        devices = devices[:limit]
        now = datetime.now(timezone.utc)
        for device in devices:
            last_seen = datetime.fromisoformat(device["last_seen"])
            device["status"] = "online" if now - last_seen <= timedelta(minutes=3) else "offline"
        next_cursor = None
        if has_more and devices:
            last = devices[-1]
            raw_cursor = f"{last['first_seen']}\0{last['sensor_id']}".encode("utf-8")
            next_cursor = base64.urlsafe_b64encode(raw_cursor).decode("ascii").rstrip("=")
        return {"devices": devices, "limit": limit, "has_more": has_more, "next_cursor": next_cursor}

    @app.get("/api/incidents")
    async def incidents(response: Response, limit: int = Query(100, ge=1, le=500),
                        offset: int = Query(0, ge=0, le=10000),
                        cursor: str | None = Query(default=None, max_length=64),
                        status: Literal["OPEN", "ACKNOWLEDGED", "CLOSED"] | None = None,
                        _: Identity = Depends(operator)):
        before_id = None
        if cursor:
            if offset:
                raise HTTPException(status_code=400, detail="Use either cursor or legacy offset, not both")
            try:
                padded = cursor + "=" * (-len(cursor) % 4)
                decoded = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True).decode("ascii")
                if not (decoded.isascii() and decoded.isdigit() and decoded[0] != "0" and len(decoded) <= 19):
                    raise ValueError("non-canonical incident ID")
                before_id = int(decoded)
                if before_id < 1 or before_id > 2**63 - 1:
                    raise ValueError("invalid incident ID")
            except (binascii.Error, UnicodeDecodeError, ValueError, UnicodeEncodeError):
                raise HTTPException(status_code=400, detail="Invalid incident cursor") from None
            entries, has_more, next_id = await asyncio.to_thread(
                db.list_incidents_cursor, limit, before_id, status)
        elif offset:
            entries = await asyncio.to_thread(db.list_incidents, limit, offset, status)
            metrics = await asyncio.to_thread(db.stats)
            total = metrics[status.lower()] if status else metrics["total"]
            has_more = offset + len(entries) < total
            next_id = int(entries[-1]["id"]) if has_more and entries else None
        else:
            entries, has_more, next_id = await asyncio.to_thread(
                db.list_incidents_cursor, limit, None, status)
        if cursor or not offset:
            metrics = await asyncio.to_thread(db.stats)
            total = metrics[status.lower()] if status else metrics["total"]
        response.headers["X-Total-Count"] = str(total)
        response.headers["X-Has-More"] = "true" if has_more else "false"
        response.headers["X-Next-Cursor"] = (base64.urlsafe_b64encode(str(next_id).encode("ascii")).decode("ascii").rstrip("=")
                                               if next_id is not None else "")
        return enrich_incidents(entries)

    @app.get("/api/incidents/export")
    async def export_incidents(_: Identity = Depends(operator)):
        entries = await asyncio.to_thread(db.list_incidents, 500, 0, None)
        total = (await asyncio.to_thread(db.stats))["total"]
        truncated = total > len(entries)
        return {"organization": cfg.organization, "exported_at": db.now(), "count": len(entries),
                "total": total, "limit": 500, "truncated": truncated,
                "warning": "Export is truncated at 500 incidents; use the cursor-paginated incidents API for complete retrieval." if truncated else None,
                "incidents": enrich_incidents(entries)}

    @app.get("/api/incidents/{incident_id}")
    async def incident(incident_id: int, _: Identity = Depends(operator)):
        try:
            found = await asyncio.to_thread(db.get_incident, incident_id)
        except KeyError:
            raise HTTPException(404, "Incident not found")
        return enrich_incidents(found)

    @app.get("/api/incidents/{incident_id}/audit")
    async def audit(incident_id: int, _: Identity = Depends(operator)):
        try:
            await asyncio.to_thread(db.get_incident, incident_id)
        except KeyError:
            raise HTTPException(404, "Incident not found")
        return await asyncio.to_thread(db.audit, incident_id)

    async def change_status(incident_id: int, status: str, identity: Identity):
        permit(identity, "triage")
        try:
            updated = await asyncio.to_thread(db.update_incident, incident_id, status=status,
                                              actor=identity.username)
        except KeyError:
            raise HTTPException(404, "Incident not found")
        except ValueError as exc:
            raise HTTPException(409, str(exc))
        await broadcast({"type": "incident.updated", "incident": updated})
        return updated

    @app.post("/api/incidents/{incident_id}/acknowledge")
    async def acknowledge(incident_id: int, identity: Identity = Depends(operator)):
        return await change_status(incident_id, "ACKNOWLEDGED", identity)

    @app.post("/api/incidents/{incident_id}/close")
    async def close(incident_id: int, identity: Identity = Depends(operator)):
        return await change_status(incident_id, "CLOSED", identity)

    async def firewall_action(incident_id: int, operation: str, identity: Identity):
        permit(identity, "respond")
        async with firewall_action_lock:
            try:
                current = await asyncio.to_thread(db.get_incident, incident_id)
            except KeyError:
                raise HTTPException(404, "Incident not found")
            address = current.get("source_ip")
            if not address:
                raise HTTPException(409, "This signal has no safely attributable source IP; choose an upstream switch/firewall workflow")
            intent = f"PENDING|{operation}|{address}|{identity.username}"
            expiry = None
            if operation == "block":
                expiry = (datetime.now(timezone.utc) + timedelta(minutes=cfg.block_minutes)).isoformat()
                existing_expiry = await asyncio.to_thread(
                    db.latest_firewall_block_expiry, address, datetime.now(timezone.utc).isoformat())
                if existing_expiry:
                    existing = datetime.fromisoformat(existing_expiry)
                    if existing.tzinfo is None:
                        raise HTTPException(409, "A persisted firewall expiry is invalid; reconcile it before retrying")
                    if existing.astimezone(timezone.utc) > datetime.fromisoformat(expiry):
                        expiry = existing.astimezone(timezone.utc).isoformat()
                await asyncio.to_thread(db.update_incident, incident_id, action=intent,
                                        action_expires_at=expiry, actor=identity.username)
                result, updated = await apply_firewall_action(incident_id, operation, address, identity.username,
                                                              action_expires_at=expiry, lock_held=True)
            else:
                if cfg.firewall_enabled and not cfg.firewall_dry_run:
                    await asyncio.to_thread(db.stage_ip_unblock, address, incident_id, identity.username)
                else:
                    await asyncio.to_thread(db.update_incident, incident_id, action=intent,
                                            action_expires_at=None, actor=identity.username)
                result, updated = await apply_firewall_action(incident_id, operation, address, identity.username,
                                                              lock_held=True)
                if result is not None and result.state == "APPLIED":
                    completed = await asyncio.to_thread(db.complete_ip_unblock, address, identity.username)
                    for related in completed:
                        if related["id"] != incident_id:
                            await broadcast({"type": "incident.updated", "incident": related})
        if result is None:
            raise HTTPException(409, updated["action"])
        if result.state not in {"APPLIED", "PLANNED"}:
            raise HTTPException(409, result.action)
        return {"incident": updated, "state": result.state, "action": result.action, "command": result.command}

    @app.post("/api/incidents/{incident_id}/block")
    async def block(incident_id: int, identity: Identity = Depends(operator)):
        return await firewall_action(incident_id, "block", identity)

    @app.post("/api/incidents/{incident_id}/unblock")
    async def unblock(incident_id: int, identity: Identity = Depends(operator)):
        return await firewall_action(incident_id, "unblock", identity)

    @app.post("/api/v1/events", status_code=202)
    async def ingest(batch: EventBatch, request: Request,
                     sensor_id: str | None = Header(default=None, alias="X-Sensor-ID"),
                     authorization: str | None = Header(default=None)):
        authenticated_sensor = security.require_sensor(sensor_id, authorization)
        if len(batch.events) > cfg.max_batch_events:
            raise HTTPException(413, f"Batch limit is {cfg.max_batch_events} events")
        now = datetime.now(timezone.utc)
        accepted, rejected = [], []
        for event in batch.events:
            if event.sensor_id != authenticated_sensor:
                raise HTTPException(403, "Event sensor_id must match the authenticated sensor")
            allowed_sources = cfg.sensor_source_types.get(authenticated_sensor)
            if allowed_sources is None:
                raise HTTPException(403, "No source-type policy is configured for this sensor")
            if event.source_type not in allowed_sources:
                raise HTTPException(403, "Event source_type is not permitted for the authenticated sensor")
            if event.observed_at < now - timedelta(days=7) or event.observed_at > now + timedelta(minutes=5):
                raise HTTPException(422, "observed_at is outside the accepted clock-skew window")
            if pipeline is None or not pipeline.submit(event):
                rejected.append(str(event.event_id))
            else:
                accepted.append(str(event.event_id))
        if not accepted:
            raise HTTPException(503, "Telemetry queue is full; retry rejected event IDs", headers={"Retry-After": "1"})
        return {"accepted": len(accepted), "rejected": len(rejected),
                "accepted_event_ids": accepted, "rejected_event_ids": rejected,
                "delivery": "asynchronous; poll the authenticated event receipt endpoint before discarding source-side retry data"}

    @app.post("/api/v1/heartbeat")
    async def endpoint_heartbeat(heartbeat: EndpointHeartbeat,
                                 sensor_id: str | None = Header(default=None, alias="X-Sensor-ID"),
                                 authorization: str | None = Header(default=None)):
        authenticated_sensor = security.require_sensor(sensor_id, authorization)
        allowed_sources = cfg.sensor_source_types.get(authenticated_sensor, ())
        if "endpoint-agent" not in allowed_sources:
            raise HTTPException(403, "This sensor is not provisioned for endpoint-agent heartbeats")
        device = await asyncio.to_thread(db.upsert_endpoint_device, authenticated_sensor,
                                         heartbeat.platform, heartbeat.hostname,
                                         heartbeat.os_version, heartbeat.agent_version)
        return {"status": "acknowledged", "last_seen": device["last_seen"]}

    @app.get("/api/v1/events/{event_id}/receipt")
    async def event_receipt(event_id: UUID,
                            sensor_id: str | None = Header(default=None, alias="X-Sensor-ID"),
                            authorization: str | None = Header(default=None)):
        authenticated_sensor = security.require_sensor(sensor_id, authorization)
        processed = await asyncio.to_thread(db.has_event, authenticated_sensor, str(event_id))
        return {"event_id": str(event_id), "status": "processed" if processed else "pending"}

    @app.post("/api/v1/events/receipts")
    async def event_receipts(batch: EventReceiptBatch,
                             sensor_id: str | None = Header(default=None, alias="X-Sensor-ID"),
                             authorization: str | None = Header(default=None)):
        authenticated_sensor = security.require_sensor(sensor_id, authorization)
        event_ids = [str(event_id) for event_id in batch.event_ids]
        processed = await asyncio.to_thread(db.processed_event_ids, authenticated_sensor, event_ids)
        return {"statuses": {event_id: "processed" if event_id in processed else "pending"
                              for event_id in event_ids}}

    @app.websocket("/ws")
    async def websocket(websocket: WebSocket, ticket: str | None = Query(default=None)):
        if not security.consume_ws_ticket(ticket):
            await websocket.close(code=4401, reason="Valid one-time ticket required")
            return
        async with clients_lock:
            if len(clients) >= max_websocket_clients:
                await websocket.close(code=4429, reason="WebSocket connection capacity reached")
                return
            await websocket.accept()
            clients.add(websocket)
            send_lock = asyncio.Lock()
            client_send_locks[websocket] = send_lock
        try:
            async with send_lock:
                await asyncio.wait_for(websocket.send_json({"type": "connected", "organization": cfg.organization}), timeout=2.0)
            while True:
                try:
                    await asyncio.wait_for(websocket.receive_text(), timeout=30)
                except asyncio.TimeoutError:
                    async with send_lock:
                        await asyncio.wait_for(websocket.send_json({"type": "heartbeat"}), timeout=2.0)
        except WebSocketDisconnect:
            pass
        except (asyncio.TimeoutError, RuntimeError):
            pass
        finally:
            clients.discard(websocket)
            client_send_locks.pop(websocket, None)

    return app


app = create_app()
