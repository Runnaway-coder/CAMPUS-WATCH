from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import platform
import re
import socket
import sqlite3
import ssl
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Iterator
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener
from uuid import NAMESPACE_URL, uuid5

AGENT_VERSION = "0.1.0"
DEFAULT_POLL_SECONDS = 30
DEFAULT_HEARTBEAT_SECONDS = 60
DEFAULT_BATCH_SIZE = 25
DEFAULT_OUTBOX_LIMIT = 5000
RESEND_AFTER_SECONDS = 120
MAX_EVENT_XML_BYTES = 4 * 1024 * 1024
POST_KILL_WAIT_SECONDS = 5
READER_JOIN_SECONDS = 5
MAX_WINDOWS_QUERY_EVENTS = 100
_WINDOWS_QUERY_GATE = threading.Lock()

SECURITY_CHANNEL = "Security"
DEFENDER_CHANNEL = "Microsoft-Windows-Windows Defender/Operational"
CHANNEL_EVENT_IDS = {
    SECURITY_CHANNEL: (4625,),
    DEFENDER_CHANNEL: (1116, 1121),
}
XML_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
SENSOR_ID_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]{1,96}$")
VERSION_PATTERN = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")


class AgentConfigError(ValueError):
    pass


class OutboxFullError(RuntimeError):
    pass


class AgentHTTPError(RuntimeError):
    def __init__(self, status: int):
        super().__init__(f"CampusWatch API returned HTTP {status}")
        self.status = status


@dataclass(frozen=True)
class AgentConfig:
    api_base_url: str
    sensor_id: str
    sensor_token: str = field(repr=False)
    state_path: Path = Path(r"C:\ProgramData\CampusWatch\state\agent.sqlite3")
    poll_interval_seconds: int = DEFAULT_POLL_SECONDS
    heartbeat_interval_seconds: int = DEFAULT_HEARTBEAT_SECONDS
    batch_size: int = DEFAULT_BATCH_SIZE
    max_outbox_events: int = DEFAULT_OUTBOX_LIMIT
    ca_bundle: Path | None = None

    @classmethod
    def from_mapping(cls, value: dict[str, Any]) -> "AgentConfig":
        allowed = {
            "api_base_url", "sensor_id", "sensor_token", "state_path",
            "poll_interval_seconds", "heartbeat_interval_seconds", "batch_size",
            "max_outbox_events", "ca_bundle",
        }
        unknown = set(value) - allowed
        required = {"api_base_url", "sensor_id", "sensor_token"}
        missing = required - set(value)
        if unknown or missing:
            raise AgentConfigError(f"Configuration keys invalid; missing={sorted(missing)}, unknown={sorted(unknown)}")

        base_url = value["api_base_url"]
        sensor_id = value["sensor_id"]
        token = value["sensor_token"]
        if not isinstance(base_url, str):
            raise AgentConfigError("api_base_url must be a URL string")
        parsed = urlsplit(base_url.rstrip("/"))
        local_http = parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        if (parsed.scheme != "https" and not local_http) or not parsed.hostname or parsed.username or parsed.password:
            raise AgentConfigError("api_base_url must use HTTPS (HTTP is permitted only for loopback testing)")
        if parsed.query or parsed.fragment:
            raise AgentConfigError("api_base_url cannot contain a query or fragment")
        if not isinstance(sensor_id, str) or not SENSOR_ID_PATTERN.fullmatch(sensor_id):
            raise AgentConfigError("sensor_id must use the published safe sensor-ID format")
        if not isinstance(token, str) or len(token) < 32 or any(ord(c) < 32 for c in token):
            raise AgentConfigError("sensor_token must be an independently generated secret of at least 32 characters")

        def bounded_int(name: str, default: int, low: int, high: int) -> int:
            candidate = value.get(name, default)
            if isinstance(candidate, bool) or not isinstance(candidate, int) or not low <= candidate <= high:
                raise AgentConfigError(f"{name} must be between {low} and {high}")
            return candidate

        ca_bundle = value.get("ca_bundle")
        if ca_bundle is not None and (not isinstance(ca_bundle, str) or not ca_bundle.strip()):
            raise AgentConfigError("ca_bundle must be a filesystem path when supplied")
        state_path = value.get("state_path")
        if state_path is not None and (not isinstance(state_path, str) or not state_path.strip()):
            raise AgentConfigError("state_path must be a filesystem path string when supplied")
        return cls(
            api_base_url=base_url.rstrip("/"),
            sensor_id=sensor_id,
            sensor_token=token,
            state_path=Path(state_path or str(Path(os.getenv("ProgramData", r"C:\ProgramData")) / "CampusWatch" / "state" / "agent.sqlite3")).expanduser(),
            poll_interval_seconds=bounded_int("poll_interval_seconds", DEFAULT_POLL_SECONDS, 10, 300),
            heartbeat_interval_seconds=bounded_int("heartbeat_interval_seconds", DEFAULT_HEARTBEAT_SECONDS, 30, 3600),
            batch_size=bounded_int("batch_size", DEFAULT_BATCH_SIZE, 1, 100),
            max_outbox_events=bounded_int("max_outbox_events", DEFAULT_OUTBOX_LIMIT, 100, 100_000),
            ca_bundle=Path(ca_bundle).expanduser() if ca_bundle else None,
        )


def load_config(path: Path | None = None) -> AgentConfig:
    if path is None:
        path = Path(os.getenv("ProgramData", r"C:\ProgramData")) / "CampusWatch" / "agent.json"
    try:
        with path.open("r", encoding="utf-8") as source:
            value = json.load(source)
    except (OSError, json.JSONDecodeError) as exc:
        raise AgentConfigError(f"Unable to read agent configuration ({type(exc).__name__})") from exc
    if not isinstance(value, dict):
        raise AgentConfigError("Agent configuration must be a JSON object")
    return AgentConfig.from_mapping(value)


def _utc_iso(value: str | None) -> str:
    if not value:
        return datetime.now(timezone.utc).isoformat()
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def _safe_text(value: Any, limit: int = 180) -> str:
    if value is None:
        return ""
    text = " ".join(str(value).split())
    return "".join(char for char in text if ord(char) >= 32 and ord(char) != 127)[:limit]


def _normalize_source_ip(value: str | None) -> str | None:
    raw = (value or "").strip()
    if not raw or raw in {"-", "::", "0.0.0.0"}:
        return None
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return None
    if getattr(address, "ipv4_mapped", None):
        address = address.ipv4_mapped
    if address.is_loopback or address.is_unspecified or address.is_multicast:
        return None
    return str(address)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_event_xml(xml_text: str) -> list[dict[str, Any]]:
    """Parse one or more wevtutil XML fragments without trusting event payload text."""
    cleaned = re.sub(r"<\?xml[^>]*\?>", "", xml_text, flags=re.IGNORECASE).strip()
    if not cleaned:
        return []
    try:
        root = ET.fromstring(cleaned)
    except ET.ParseError:
        try:
            root = ET.fromstring(f"<Events>{cleaned}</Events>")
        except ET.ParseError as exc:
            raise ValueError("Windows Event Log returned malformed XML") from exc
    nodes = [root] if _local_name(root.tag) == "Event" else [n for n in root.iter() if _local_name(n.tag) == "Event"]
    result = []
    for node in nodes:
        system = next((child for child in node if _local_name(child.tag) == "System"), None)
        if system is None:
            continue
        system_fields: dict[str, Any] = {}
        provider = ""
        for child in system:
            name = _local_name(child.tag)
            if name == "Provider":
                provider = child.attrib.get("Name", "")
            elif name == "TimeCreated":
                system_fields["TimeCreated"] = child.attrib.get("SystemTime")
            elif name == "EventRecordID":
                system_fields[name] = child.text
            elif name in {"EventID", "Channel", "Computer"}:
                system_fields[name] = child.text
        event_data: dict[str, str] = {}
        for parent in node.iter():
            if _local_name(parent.tag) not in {"EventData", "UserData"}:
                continue
            for child in parent:
                key = child.attrib.get("Name") or _local_name(child.tag)
                if child.text is not None:
                    event_data[key] = child.text
        try:
            event_id = int(system_fields.get("EventID", ""))
            record_id = int(system_fields.get("EventRecordID", ""))
        except (TypeError, ValueError):
            continue
        result.append({
            "event_id": event_id,
            "record_id": record_id,
            "observed_at": _utc_iso(system_fields.get("TimeCreated")),
            "channel": system_fields.get("Channel") or "",
            "computer": _safe_text(system_fields.get("Computer"), 253),
            "provider": _safe_text(provider, 160),
            "data": event_data,
        })
    return result


def normalize_windows_event(event: dict[str, Any], sensor_id: str, generation: int = 0) -> dict[str, Any] | None:
    """Normalize only a small explicit allow-list of Windows security observations."""
    source_event_id = int(event["event_id"])
    channel = str(event.get("channel") or "")
    if channel not in CHANNEL_EVENT_IDS or source_event_id not in CHANNEL_EVENT_IDS[channel]:
        return None
    record_id = int(event["record_id"])
    hostname = _safe_text(event.get("computer"), 253) or socket.gethostname()
    fields = event.get("data") if isinstance(event.get("data"), dict) else {}
    metadata: dict[str, Any] = {
        "hostname": hostname,
        "source_channel": channel,
        "source_event_id": source_event_id,
        "event_record_id": record_id,
        "source_generation": generation,
        "provider": _safe_text(event.get("provider"), 160),
    }
    kind = "security.alert"
    source_ip = None
    if channel == SECURITY_CHANNEL and source_event_id == 4625:
        kind = "endpoint.auth.failure"
        source_ip = _normalize_source_ip(fields.get("IpAddress"))
        target_user = _safe_text(fields.get("TargetUserName"), 80)
        if target_user and target_user not in {"-", "ANONYMOUS LOGON"}:
            metadata["target_user"] = target_user
        for source_key, output_key in (("LogonType", "logon_type"), ("Status", "status"),
                                       ("SubStatus", "sub_status")):
            item = _safe_text(fields.get(source_key), 32)
            if item and item != "-":
                metadata[output_key] = item
    elif channel == DEFENDER_CHANNEL and source_event_id in {1116, 1121}:
        threat = _safe_text(fields.get("Threat Name") or fields.get("Name"), 180)
        severity = _safe_text(fields.get("Severity Name") or fields.get("Severity"), 32).lower()
        severity_map = {"low": "LOW", "moderate": "MEDIUM", "medium": "MEDIUM",
                        "high": "HIGH", "severe": "CRITICAL", "critical": "CRITICAL"}
        normalized_severity = "HIGH" if source_event_id == 1121 else severity_map.get(severity, "HIGH")
        metadata["rule_id"] = f"WINDOWS_DEFENDER_{source_event_id}"
        metadata["severity"] = normalized_severity
        metadata["summary"] = _safe_text(
            f"Microsoft Defender event {source_event_id} on {hostname}; "
            f"threat={threat or 'unspecified'}; severity={normalized_severity}", 1000
        )
    event_key = f"{sensor_id}|{channel}|{generation}|{record_id}"
    return {
        "schema_version": "1.0",
        "event_id": str(uuid5(NAMESPACE_URL, event_key)),
        "sensor_id": sensor_id,
        "source_type": "endpoint-agent",
        "event_type": kind,
        "observed_at": _utc_iso(event.get("observed_at")),
        "src_ip": source_ip,
        "metadata": metadata,
    }


class DurableAgentState:
    """SQLite WAL outbox; event payload and source cursor advance atomically."""
    def __init__(self, path: Path, max_events: int = DEFAULT_OUTBOX_LIMIT):
        self.path = path
        self.max_events = max_events
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass  # Windows ACLs are established by install.ps1.

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=15, isolation_level="DEFERRED")
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA busy_timeout=15000")
            db.execute("PRAGMA synchronous=FULL")
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _initialize(self) -> None:
        with closing(sqlite3.connect(self.path, timeout=15)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS cursors (
                channel TEXT PRIMARY KEY,
                generation INTEGER NOT NULL,
                last_record_id INTEGER NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS outbox (
                event_id TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                channel TEXT NOT NULL,
                record_id INTEGER NOT NULL,
                generation INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                last_sent_at TEXT
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS idx_agent_outbox_created ON outbox(created_at,event_id)")
            db.commit()

    def cursor(self, channel: str) -> tuple[int, int] | None:
        with self.connect() as db:
            row = db.execute("SELECT generation,last_record_id FROM cursors WHERE channel=?", (channel,)).fetchone()
        return (int(row["generation"]), int(row["last_record_id"])) if row else None

    def initialize_cursor(self, channel: str, record_id: int) -> None:
        with self.connect() as db:
            db.execute("INSERT OR IGNORE INTO cursors(channel,generation,last_record_id) VALUES(?,0,?)",
                       (channel, max(0, record_id)))

    def reset_channel(self, channel: str) -> int:
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT generation FROM cursors WHERE channel=?", (channel,)).fetchone()
            generation = int(row["generation"]) + 1 if row else 1
            db.execute("""INSERT INTO cursors(channel,generation,last_record_id) VALUES(?,?,0)
                ON CONFLICT(channel) DO UPDATE SET generation=excluded.generation,last_record_id=0""",
                (channel, generation))
            return generation

    def persist_capture(self, channel: str, generation: int, last_record_id: int,
                        events: list[dict[str, Any]]) -> None:
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for event in events:
                db.execute("""INSERT OR IGNORE INTO outbox
                    (event_id,payload_json,channel,record_id,generation,created_at,last_sent_at)
                    VALUES(?,?,?,?,?,?,NULL)""",
                    (event["event_id"], json.dumps(event, separators=(",", ":"), sort_keys=True),
                     channel, int(event["metadata"]["event_record_id"]), generation,
                     datetime.now(timezone.utc).isoformat()))
            count = int(db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0])
            if count > self.max_events:
                raise OutboxFullError("Local outbox capacity reached; source cursor was not advanced")
            db.execute("""INSERT INTO cursors(channel,generation,last_record_id) VALUES(?,?,?)
                ON CONFLICT(channel) DO UPDATE SET generation=excluded.generation,last_record_id=excluded.last_record_id""",
                (channel, generation, max(0, last_record_id)))

    def pending(self, limit: int = DEFAULT_BATCH_SIZE) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute("SELECT payload_json FROM outbox ORDER BY created_at,channel,record_id LIMIT ?",
                              (max(1, min(limit, 1000)),)).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]

    def count(self) -> int:
        with self.connect() as db:
            return int(db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0])

    def due_for_send(self, limit: int, resend_after_seconds: int = RESEND_AFTER_SECONDS) -> list[dict[str, Any]]:
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=resend_after_seconds)).isoformat()
        with self.connect() as db:
            rows = db.execute("""SELECT payload_json FROM outbox
                WHERE last_sent_at IS NULL OR last_sent_at<=?
                ORDER BY created_at,channel,record_id LIMIT ?""", (cutoff, max(1, min(limit, 1000)))).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]

    def mark_sent(self, event_ids: list[str]) -> None:
        if not event_ids:
            return
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            db.executemany("UPDATE outbox SET last_sent_at=? WHERE event_id=?",
                            ((now, event_id) for event_id in event_ids))

    def delete_processed(self, event_id: str) -> None:
        with self.connect() as db:
            db.execute("DELETE FROM outbox WHERE event_id=?", (event_id,))


class WindowsEventSource:
    """Bounded wevtutil XML reader; commands are fixed and never pass through a shell."""
    def __init__(self, timeout_seconds: int = 20):
        self.timeout_seconds = timeout_seconds
        self._reader_unhealthy = False

    def _query(self, channel: str, query: str | None, count: int, reverse: bool) -> list[dict[str, Any]]:
        if self._reader_unhealthy:
            raise RuntimeError("Windows Event Log source disabled after a stalled reader thread")
        if not _WINDOWS_QUERY_GATE.acquire(blocking=False):
            raise RuntimeError("Windows Event Log query is already active or quarantined")
        try:
            return self._query_once(channel, query, count, reverse)
        finally:
            if not self._reader_unhealthy:
                _WINDOWS_QUERY_GATE.release()

    def _query_once(self, channel: str, query: str | None, count: int, reverse: bool) -> list[dict[str, Any]]:
        if self._reader_unhealthy:
            raise RuntimeError("Windows Event Log source disabled after a stalled reader thread")
        if channel not in CHANNEL_EVENT_IDS:
            raise ValueError("Unsupported Windows Event Log channel")
        if not 1 <= count <= MAX_WINDOWS_QUERY_EVENTS:
            raise ValueError("Windows Event Log query count is outside bounds")
        command = ["wevtutil.exe", "qe", channel]
        if query:
            command.append(f"/q:{query}")
        command.extend(["/f:xml", f"/c:{count}", f"/rd:{'true' if reverse else 'false'}"])
        process = None
        output = bytearray()
        overflow = threading.Event()
        stopping = threading.Event()
        read_errors: list[BaseException] = []
        reader_started = False

        def stop_child_and_reader() -> bool:
            self._reader_unhealthy = True
            stopping.set()
            if process is None:
                return False
            kill_finished = threading.Event()

            def kill_child() -> None:
                try:
                    process.kill()
                except Exception:
                    pass
                finally:
                    kill_finished.set()

            try:
                threading.Thread(target=kill_child, name="campuswatch-wevtutil-kill", daemon=True).start()
                kill_completed = kill_finished.wait(timeout=POST_KILL_WAIT_SECONDS)
            except BaseException:
                kill_completed = False
                self._reader_unhealthy = True
            reaped = True
            try:
                process.wait(timeout=POST_KILL_WAIT_SECONDS)
            except BaseException:
                reaped = False
            has_reader = reader_started or collector.ident is not None
            join_completed = True
            if has_reader:
                try:
                    collector.join(timeout=READER_JOIN_SECONDS)
                except BaseException:
                    join_completed = False
            try:
                reader_stopped = not has_reader or (join_completed and not collector.is_alive())
            except BaseException:
                reader_stopped = False
            close_completed = True
            # Closing a pipe while another thread is blocked in ReadFile may itself block.
            # Close only after the reader has stopped; otherwise quarantine this source.
            if reader_stopped and process.stdout is not None:
                try:
                    process.stdout.close()
                except BaseException:
                    close_completed = False
            cleanup_completed = reader_stopped and reaped and kill_completed and close_completed
            if cleanup_completed:
                self._reader_unhealthy = False
            return cleanup_completed

        def collect_stdout() -> None:
            try:
                assert process is not None
                assert process.stdout is not None
                while True:
                    chunk = process.stdout.read(64 * 1024)
                    if not chunk:
                        return
                    if len(output) + len(chunk) > MAX_EVENT_XML_BYTES:
                        overflow.set()
                        process.kill()
                        return
                    output.extend(chunk)
            except BaseException as exc:
                if not stopping.is_set():
                    read_errors.append(exc)

        collector = threading.Thread(target=collect_stdout, name="campuswatch-wevtutil-reader", daemon=True)
        process = subprocess.Popen(command, shell=False, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, bufsize=0)
        # From this point forward, the process gate stays owned until child, reader,
        # and pipe cleanup are confirmed; any setup exception fails closed.
        self._reader_unhealthy = True
        try:
            collector.start()
            reader_started = True
        except BaseException:
            stop_child_and_reader()
            raise
        try:
            return_code = process.wait(timeout=self.timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            stop_child_and_reader()
            raise RuntimeError(f"wevtutil timed out for {channel}") from exc
        except BaseException:
            stop_child_and_reader()
            raise
        try:
            collector.join(timeout=READER_JOIN_SECONDS)
        except BaseException:
            stop_child_and_reader()
            raise
        try:
            reader_alive = collector.is_alive()
        except BaseException:
            stop_child_and_reader()
            raise
        if reader_alive:
            stop_child_and_reader()
            raise RuntimeError("Windows Event Log reader did not stop after child exit")
        try:
            stdout = process.stdout
            if stdout is not None:
                stdout.close()
        except BaseException:
            self._reader_unhealthy = True
            stop_child_and_reader()
            raise
        self._reader_unhealthy = False
        if read_errors:
            raise RuntimeError("Could not read bounded Windows Event Log output") from read_errors[0]
        if overflow.is_set():
            raise RuntimeError("Windows Event Log response exceeded the configured 4 MiB safety limit")
        text = bytes(output).decode("utf-8", errors="replace")
        if return_code:
            raise RuntimeError(f"wevtutil failed for {channel} (exit={return_code})")
        return parse_event_xml(text)

    def latest_record_id(self, channel: str) -> int:
        events = self._query(channel, "*[System]", 1, reverse=True)
        return int(events[0]["record_id"]) if events else 0

    def read_after(self, channel: str, last_record_id: int, count: int) -> list[dict[str, Any]]:
        ids = " or ".join(f"EventID={event_id}" for event_id in CHANNEL_EVENT_IDS[channel])
        xpath = f"*[System[({ids}) and (EventRecordID > {max(0, int(last_record_id))})]]"
        events = self._query(channel, xpath, count, reverse=False)
        return sorted(events, key=lambda event: int(event["record_id"]))


class _RejectRedirects(HTTPRedirectHandler):
    """Never forward sensor credentials or event payloads through redirects."""
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


class AgentAPI:
    def __init__(self, config: AgentConfig, timeout_seconds: int = 12):
        self.config = config
        self.timeout_seconds = timeout_seconds
        self.ssl_context = ssl.create_default_context(cafile=str(config.ca_bundle) if config.ca_bundle else None)
        self.opener = build_opener(_RejectRedirects(), HTTPSHandler(context=self.ssl_context))

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else None
        headers = {
            "Accept": "application/json",
            "X-Sensor-ID": self.config.sensor_id,
            "Authorization": f"Bearer {self.config.sensor_token}",
            "User-Agent": f"CampusWatch-Windows-Agent/{AGENT_VERSION}",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = Request(f"{self.config.api_base_url}{path}", data=data, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=self.timeout_seconds) as response:
                body = response.read(1024 * 1024)
                if len(body) >= 1024 * 1024:
                    raise RuntimeError("CampusWatch API response exceeded 1 MiB")
                parsed = json.loads(body.decode("utf-8")) if body else {}
                return parsed if isinstance(parsed, dict) else {}
        except HTTPError as exc:
            raise AgentHTTPError(exc.code) from None
        except URLError as exc:
            raise RuntimeError(f"CampusWatch transport failed ({type(exc.reason).__name__})") from None

    def heartbeat(self) -> dict[str, Any]:
        hostname = _safe_text(socket.gethostname(), 253) or "windows-endpoint"
        os_version = _safe_text(platform.platform(), 128) or "Windows"
        return self._request("POST", "/api/v1/heartbeat", {
            "platform": "windows",
            "hostname": hostname,
            "os_version": os_version,
            "agent_version": AGENT_VERSION,
        })

    def ingest(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        return self._request("POST", "/api/v1/events", {"events": events})

    def receipts(self, event_ids: list[str]) -> dict[str, Any]:
        return self._request("POST", "/api/v1/events/receipts", {"event_ids": event_ids})


def delivery_cycle(state: DurableAgentState, api: AgentAPI, batch_size: int,
                   resend_after_seconds: int = RESEND_AFTER_SECONDS) -> None:
    """Delete only events with a processed receipt; 202 alone never discards local data."""
    pending = state.pending(limit=batch_size)
    if pending:
        try:
            result = api.receipts([event["event_id"] for event in pending])
            statuses = result.get("statuses", {})
            if isinstance(statuses, dict):
                for event in pending:
                    if statuses.get(event["event_id"]) == "processed":
                        state.delete_processed(event["event_id"])
        except AgentHTTPError as exc:
            if exc.status in {401, 403}:
                raise
        except Exception:
            pass

    due = state.due_for_send(batch_size, resend_after_seconds)
    if not due:
        return
    try:
        response = api.ingest(due)
    except AgentHTTPError:
        raise
    except Exception:
        return  # retained durably; retry on the next pass
    accepted = response.get("accepted_event_ids", [])
    if isinstance(accepted, list):
        valid_ids = {event["event_id"] for event in due}
        state.mark_sent([event_id for event_id in accepted if isinstance(event_id, str) and event_id in valid_ids])


def _setup_logger(log_path: Path) -> logging.Logger:
    logger = logging.getLogger("campuswatch.windows_agent")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(log_path, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.addHandler(handler)
    return logger


def run_agent(stop_event: threading.Event, config: AgentConfig, *,
              source: WindowsEventSource | None = None, api: AgentAPI | None = None,
              logger: logging.Logger | None = None) -> None:
    data_dir = config.state_path.parent
    logger = logger or _setup_logger(data_dir / "agent.log")
    source = source or WindowsEventSource()
    api = api or AgentAPI(config)
    state = DurableAgentState(config.state_path, config.max_outbox_events)
    last_heartbeat = 0.0
    last_error_log: dict[str, float] = {}

    def report_error(key: str, message: str) -> None:
        now = time.monotonic()
        if now - last_error_log.get(key, 0.0) >= 300:
            logger.warning("%s", message)
            last_error_log[key] = now

    try:
        while not stop_event.is_set():
            now = time.monotonic()
            if now - last_heartbeat >= config.heartbeat_interval_seconds:
                try:
                    api.heartbeat()
                    last_heartbeat = now
                except AgentHTTPError as exc:
                    report_error("heartbeat", f"Endpoint heartbeat rejected by CampusWatch (HTTP {exc.status}); retrying")
                except Exception as exc:
                    report_error("heartbeat", f"Endpoint heartbeat failed ({type(exc).__name__}); retrying")

            if state.count() < config.max_outbox_events:
                for channel, event_ids in CHANNEL_EVENT_IDS.items():
                    if stop_event.is_set() or state.count() >= config.max_outbox_events:
                        break
                    try:
                        cursor = state.cursor(channel)
                        if cursor is None:
                            latest = source.latest_record_id(channel)
                            state.initialize_cursor(channel, latest)
                            logger.info("Initialized %s cursor at current tail; pre-install history is not backfilled", channel)
                            continue
                        generation, last_record_id = cursor
                        latest = source.latest_record_id(channel)
                        if latest < last_record_id:
                            generation = state.reset_channel(channel)
                            last_record_id = 0
                            logger.warning("Detected %s event-log record-ID reset; starting a new replay generation", channel)
                        events = source.read_after(channel, last_record_id, min(config.batch_size, MAX_WINDOWS_QUERY_EVENTS))
                        if not events:
                            continue
                        payloads = [normalize_windows_event(event, config.sensor_id, generation) for event in events]
                        rejected_at = next((index for index, payload in enumerate(payloads) if payload is None), None)
                        if rejected_at == 0:
                            raise RuntimeError("first Windows Event Log record could not be normalized; cursor unchanged")
                        accepted = payloads if rejected_at is None else payloads[:rejected_at]
                        checkpoint_index = len(events) - 1 if rejected_at is None else rejected_at - 1
                        highest = int(events[checkpoint_index]["record_id"])
                        state.persist_capture(channel, generation, highest, accepted)
                        logger.info("Queued %s Windows security observation(s) from %s", len(accepted), channel)
                        if rejected_at is not None:
                            raise RuntimeError("Windows Event Log record could not be normalized; cursor paused before rejected record")
                    except OutboxFullError:
                        report_error("outbox-full", "Local durable outbox is full; event-log cursor is paused")
                        break
                    except Exception as exc:
                        report_error(f"channel:{channel}", f"Unable to read {channel} event log ({type(exc).__name__}); permissions and channel state require review")

            try:
                delivery_cycle(state, api, config.batch_size)
            except AgentHTTPError as exc:
                report_error("api-rejection", f"CampusWatch returned HTTP {exc.status}; local events remain queued")
            except Exception as exc:
                report_error("delivery", f"Telemetry delivery failed ({type(exc).__name__}); local events remain queued")
            stop_event.wait(config.poll_interval_seconds)
    finally:
        logger.info("CampusWatch Windows telemetry agent stopped")


if os.name == "nt":  # pywin32 is installed only on the Windows target.
    try:
        import servicemanager
        import win32service
        import win32serviceutil

        class CampusWatchAgentService(win32serviceutil.ServiceFramework):
            _svc_name_ = "CampusWatchAgent"
            _svc_display_name_ = "CampusWatch Windows Telemetry Agent"
            _svc_description_ = "Read-only Windows security telemetry collector for an authorized CampusWatch server."

            def __init__(self, args):
                super().__init__(args)
                self.stop_event = threading.Event()

            def SvcStop(self):
                self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
                self.stop_event.set()

            def SvcDoRun(self):
                servicemanager.LogInfoMsg("CampusWatch Windows telemetry agent starting")
                try:
                    config = load_config()
                    run_agent(self.stop_event, config)
                except Exception as exc:
                    logger = _setup_logger(Path(os.getenv("ProgramData", r"C:\ProgramData")) / "CampusWatch" / "state" / "agent.log")
                    logger.exception("Agent service stopped during startup/runtime (%s)", type(exc).__name__)
                    raise

    except ImportError:
        CampusWatchAgentService = None  # type: ignore[assignment,misc]
else:
    CampusWatchAgentService = None  # type: ignore[assignment,misc]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CampusWatch Windows endpoint telemetry agent")
    parser.add_argument("--check-config", action="store_true", help="validate config without starting a service")
    args, service_args = parser.parse_known_args(argv)
    if args.check_config:
        config = load_config()
        print(f"Configuration valid for sensor {config.sensor_id}; API origin={urlsplit(config.api_base_url).netloc}")
        return 0
    if os.name != "nt":
        parser.error("This agent reads Windows Event Logs and can run as a service only on Windows 10/11")
    if CampusWatchAgentService is None:
        parser.error("pywin32 is required; install the pinned Windows agent requirements first")
    import win32serviceutil
    win32serviceutil.HandleCommandLine(CampusWatchAgentService)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
