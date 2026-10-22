from __future__ import annotations

import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from .events import Detection


class Database:
    """Single-node durable store. One connection per operation; no process-global cursor state."""
    def __init__(self, path: str):
        self.path = path
        self._stats_lock = threading.Lock()
        self._stats_cache: dict[str, int] | None = None
        self._stats_expires = 0.0
        self._endpoint_health_lock = threading.Lock()
        self._endpoint_health_cache: dict[str, int] | None = None
        self._endpoint_health_cache_ids: tuple[str, ...] = ()
        self._endpoint_health_expires = 0.0
        self._memory_uri = f"file:campuswatch-{uuid4().hex}?mode=memory&cache=shared" if path == ":memory:" else None
        self._memory_keeper = (sqlite3.connect(self._memory_uri, uri=True, timeout=15)
                               if self._memory_uri else None)
        if path != ":memory:":
            Path(path).expanduser().parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self._memory_uri or self.path, uri=bool(self._memory_uri),
                             timeout=15, isolation_level="DEFERRED")
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA busy_timeout=15000")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def initialize(self) -> None:
        if self.path != ":memory:":
            with self.connect() as journal:
                journal.execute("PRAGMA journal_mode=WAL")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            version = int(db.execute("PRAGMA user_version").fetchone()[0])
            if version > 6:
                raise RuntimeError(f"Database schema version {version} is newer than this application supports")
            db.execute("""CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id TEXT NOT NULL,
                event_id TEXT NOT NULL DEFAULT '',
                title TEXT NOT NULL,
                severity TEXT NOT NULL CHECK(severity IN ('CRITICAL','HIGH','MEDIUM','LOW')),
                source_ip TEXT,
                actor_mac TEXT,
                target TEXT NOT NULL,
                evidence TEXT NOT NULL,
                source_type TEXT NOT NULL DEFAULT 'unknown',
                sensor_id TEXT NOT NULL DEFAULT 'unknown',
                confidence REAL NOT NULL DEFAULT 0.0,
                response_eligible INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN','ACKNOWLEDGED','CLOSED')),
                action TEXT NOT NULL DEFAULT 'Observed',
                action_operation TEXT NOT NULL DEFAULT '',
                action_actor TEXT NOT NULL DEFAULT '',
                action_expires_at TEXT,
                observed_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )""")
            columns = {row[1] for row in db.execute("PRAGMA table_info(incidents)")}
            required = {"id", "rule_id", "event_id", "title", "severity", "source_ip", "actor_mac", "target",
                        "evidence", "source_type", "sensor_id", "confidence", "response_eligible", "status",
                        "action", "observed_at", "created_at", "updated_at"}
            missing_base = (required - {"event_id"}) - columns
            if missing_base:
                raise RuntimeError(f"Incompatible incidents table; missing={sorted(missing_base)}; back up and migrate explicitly")
            if "event_id" not in columns:
                db.execute("ALTER TABLE incidents ADD COLUMN event_id TEXT NOT NULL DEFAULT ''")
            if "action_operation" not in columns:
                db.execute("ALTER TABLE incidents ADD COLUMN action_operation TEXT NOT NULL DEFAULT ''")
            if "action_actor" not in columns:
                db.execute("ALTER TABLE incidents ADD COLUMN action_actor TEXT NOT NULL DEFAULT ''")
            if "action_expires_at" not in columns:
                db.execute("ALTER TABLE incidents ADD COLUMN action_expires_at TEXT")
            db.execute("""CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER REFERENCES incidents(id) ON DELETE SET NULL,
                event TEXT NOT NULL,
                actor TEXT NOT NULL,
                created_at TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS event_receipts (
                sensor_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                received_at TEXT NOT NULL,
                PRIMARY KEY(sensor_id, event_id)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS endpoint_devices (
                sensor_id TEXT PRIMARY KEY,
                platform TEXT NOT NULL CHECK(platform IN ('windows')),
                hostname TEXT NOT NULL,
                os_version TEXT NOT NULL,
                agent_version TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS suppressions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id TEXT NOT NULL,
                match_field TEXT NOT NULL CHECK(match_field IN ('source_ip','target','sensor_id','actor_mac')),
                match_value TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS asset_identity (
                ip TEXT PRIMARY KEY,
                owner TEXT NOT NULL DEFAULT '',
                asset TEXT NOT NULL DEFAULT '',
                location TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL
            )""")
            table_requirements = {
                "audit_log": {"id", "incident_id", "event", "actor", "created_at"},
                "event_receipts": {"sensor_id", "event_id", "received_at"},
                "endpoint_devices": {"sensor_id", "platform", "hostname", "os_version", "agent_version",
                                     "first_seen", "last_seen"},
                "suppressions": {"id", "rule_id", "match_field", "match_value", "reason", "created_by",
                                 "created_at", "expires_at"},
                "asset_identity": {"ip", "owner", "asset", "location", "updated_at", "updated_by"},
            }
            for table, expected in table_requirements.items():
                present = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
                missing = expected - present
                if missing:
                    raise RuntimeError(f"Incompatible {table} table; missing={sorted(missing)}; back up and migrate explicitly")
            db.execute("CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at DESC, id DESC)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, severity)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_incidents_status_id ON incidents(status, id DESC)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_incidents_action ON incidents(action)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_incidents_active_action "
                       "ON incidents(action_operation,action_expires_at)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_incidents_active_ip_expiry "
                       "ON incidents(source_ip,action_operation,action_expires_at DESC)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_audit_incident ON audit_log(incident_id, id DESC)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_receipts_received ON event_receipts(received_at)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_endpoint_devices_last_seen ON endpoint_devices(last_seen DESC)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_endpoint_devices_first_seen "
                       "ON endpoint_devices(first_seen DESC,sensor_id DESC)")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_incident_event_rule "
                       "ON incidents(sensor_id,event_id,rule_id) WHERE event_id != ''")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_suppressions_unique "
                       "ON suppressions(rule_id,match_field,match_value)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_suppressions_expiry ON suppressions(expires_at)")
            db.execute("PRAGMA user_version=6")
        if self.path != ":memory:":
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    def close(self) -> None:
        if self._memory_keeper is not None:
            self._memory_keeper.close()
            self._memory_keeper = None

    def _invalidate_stats(self) -> None:
        with self._stats_lock:
            self._stats_cache = None
            self._stats_expires = 0.0

    @staticmethod
    def now() -> str:
        return datetime.now(timezone.utc).isoformat()

    def claim_event(self, sensor_id: str, event_id: str) -> bool:
        """Return false on replay. Receipt insertion is the idempotency boundary."""
        with self.connect() as db:
            cursor = db.execute(
                "INSERT OR IGNORE INTO event_receipts(sensor_id,event_id,received_at) VALUES(?,?,?)",
                (sensor_id, event_id, self.now()),
            )
            return cursor.rowcount == 1

    def has_event(self, sensor_id: str, event_id: str) -> bool:
        with self.connect() as db:
            return db.execute("SELECT 1 FROM event_receipts WHERE sensor_id=? AND event_id=?",
                              (sensor_id, event_id)).fetchone() is not None

    def processed_event_ids(self, sensor_id: str, event_ids: list[str]) -> set[str]:
        ids = list(dict.fromkeys(event_ids))[:100]
        if not ids:
            return set()
        placeholders = ",".join("?" for _ in ids)
        with self.connect() as db:
            rows = db.execute(f"SELECT event_id FROM event_receipts WHERE sensor_id=? AND event_id IN ({placeholders})",
                              [sensor_id, *ids]).fetchall()
        return {str(row["event_id"]) for row in rows}

    # --- Suppression (alert tuning) ---------------------------------------

    def list_suppressions(self) -> list[dict[str, Any]]:
        now = self.now()
        with self.connect() as db:
            db.execute("DELETE FROM suppressions WHERE expires_at IS NOT NULL AND expires_at <= ?", (now,))
            rows = db.execute("SELECT * FROM suppressions ORDER BY id DESC LIMIT 500").fetchall()
        return [dict(row) for row in rows]

    def add_suppression(self, rule_id: str, match_field: str, match_value: str, reason: str,
                        actor: str, expires_at: str | None) -> dict[str, Any]:
        now = self.now()
        with self.connect() as db:
            db.execute("""INSERT INTO suppressions(rule_id,match_field,match_value,reason,created_by,created_at,expires_at)
                VALUES(?,?,?,?,?,?,?)
                ON CONFLICT(rule_id,match_field,match_value) DO UPDATE SET
                    reason=excluded.reason, created_by=excluded.created_by,
                    created_at=excluded.created_at, expires_at=excluded.expires_at""",
                (rule_id, match_field, match_value, reason[:500], actor[:120], now, expires_at))
            row = db.execute("SELECT * FROM suppressions WHERE rule_id=? AND match_field=? AND match_value=?",
                             (rule_id, match_field, match_value)).fetchone()
            self._audit(db, None,
                        f"Suppression set: rule={rule_id} {match_field}={match_value} "
                        f"expires={expires_at or 'never'} reason={reason[:200]}", actor, now)
        return dict(row)

    def remove_suppression(self, suppression_id: int, actor: str) -> bool:
        now = self.now()
        with self.connect() as db:
            row = db.execute("SELECT * FROM suppressions WHERE id=?", (suppression_id,)).fetchone()
            if row is None:
                return False
            db.execute("DELETE FROM suppressions WHERE id=?", (suppression_id,))
            self._audit(db, None,
                        f"Suppression removed: rule={row['rule_id']} {row['match_field']}={row['match_value']}",
                        actor, now)
        return True

    def suppression_for(self, detection: Detection) -> dict[str, Any] | None:
        now = self.now()
        with self.connect() as db:
            row = db.execute(
                """SELECT * FROM suppressions
                   WHERE (rule_id=? OR rule_id='*') AND (expires_at IS NULL OR expires_at > ?)
                     AND ((match_field='source_ip' AND match_value=?)
                       OR (match_field='target' AND match_value=?)
                       OR (match_field='sensor_id' AND match_value=?)
                       OR (match_field='actor_mac' AND match_value=?))
                   ORDER BY (rule_id='*') ASC, id DESC LIMIT 1""",
                (detection.rule_id, now, detection.source_ip or "", detection.target or "",
                 detection.sensor_id or "", detection.actor_mac or "")).fetchone()
        return dict(row) if row else None

    # --- Campus identity map ------------------------------------------------

    def set_asset_identity(self, ip: str, owner: str, asset: str, location: str,
                           actor: str) -> dict[str, Any]:
        now = self.now()
        with self.connect() as db:
            db.execute("""INSERT INTO asset_identity(ip,owner,asset,location,updated_at,updated_by)
                VALUES(?,?,?,?,?,?)
                ON CONFLICT(ip) DO UPDATE SET owner=excluded.owner, asset=excluded.asset,
                    location=excluded.location, updated_at=excluded.updated_at, updated_by=excluded.updated_by""",
                (ip, owner[:120], asset[:120], location[:120], now, actor[:120]))
            row = db.execute("SELECT * FROM asset_identity WHERE ip=?", (ip,)).fetchone()
            self._audit(db, None, f"Identity map set: {ip} owner={owner[:80] or '-'} asset={asset[:80] or '-'} "
                                  f"location={location[:80] or '-'}", actor, now)
        return dict(row)

    def list_asset_identity(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM asset_identity ORDER BY ip LIMIT 5000").fetchall()
        return [dict(row) for row in rows]

    def remove_asset_identity(self, ip: str, actor: str) -> bool:
        now = self.now()
        with self.connect() as db:
            cursor = db.execute("DELETE FROM asset_identity WHERE ip=?", (ip,))
            if cursor.rowcount:
                self._audit(db, None, f"Identity map removed: {ip}", actor, now)
            return cursor.rowcount > 0

    def identities_for(self, ips: set[str]) -> dict[str, dict[str, Any]]:
        wanted = sorted(ip for ip in ips if ip)[:500]
        if not wanted:
            return {}
        placeholders = ",".join("?" for _ in wanted)
        with self.connect() as db:
            rows = db.execute(f"SELECT * FROM asset_identity WHERE ip IN ({placeholders})", wanted).fetchall()
        return {row["ip"]: dict(row) for row in rows}

    def attach_identities(self, payload: Any) -> Any:
        """Attach operator-maintained campus context (owner/asset/location) to incident payloads."""
        items = [payload] if isinstance(payload, dict) else payload
        if not isinstance(items, list):
            return payload
        ips = {item.get("source_ip") for item in items if isinstance(item, dict)}
        ips.update(item.get("target") for item in items if isinstance(item, dict))
        mapping = self.identities_for({ip for ip in ips if isinstance(ip, str)})
        for item in items:
            if not isinstance(item, dict):
                continue
            item["source_identity"] = mapping.get(item.get("source_ip"))
            item["target_identity"] = mapping.get(item.get("target"))
        return payload

    def upsert_endpoint_device(self, sensor_id: str, platform: str, hostname: str,
                               os_version: str, agent_version: str) -> dict[str, Any]:
        now = self.now()
        heartbeat_cutoff = (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat()
        actor = f"sensor:{sensor_id}"
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM endpoint_devices WHERE sensor_id=?", (sensor_id,)).fetchone()
            if row is None:
                db.execute("""INSERT INTO endpoint_devices
                    (sensor_id,platform,hostname,os_version,agent_version,first_seen,last_seen)
                    VALUES(?,?,?,?,?,?,?)""",
                    (sensor_id, platform, hostname, os_version, agent_version, now, now))
                self._audit(db, None, f"Endpoint agent first heartbeat: {sensor_id} ({platform})", actor, now)
            else:
                previous = dict(row)
                changed = any(previous[key] != value for key, value in {
                    "platform": platform, "hostname": hostname, "os_version": os_version,
                    "agent_version": agent_version,
                }.items())
                if changed:
                    db.execute("""UPDATE endpoint_devices SET platform=?,hostname=?,os_version=?,agent_version=?,last_seen=?
                        WHERE sensor_id=?""", (platform, hostname, os_version, agent_version, now, sensor_id))
                    self._audit(db, None, f"Endpoint inventory changed: {sensor_id}", actor, now)
                elif previous["last_seen"] < heartbeat_cutoff:
                    db.execute("UPDATE endpoint_devices SET last_seen=? WHERE sensor_id=?", (now, sensor_id))
            result = db.execute("SELECT * FROM endpoint_devices WHERE sensor_id=?", (sensor_id,)).fetchone()
        with self._endpoint_health_lock:
            self._endpoint_health_expires = 0.0
        return dict(result)

    def endpoint_health_counts(self, sensor_ids: tuple[str, ...], ttl_seconds: float = 30.0) -> dict[str, int]:
        cache_ids = tuple(sorted(set(sensor_ids)))
        if not cache_ids:
            return {"enrolled": 0, "online": 0}
        now_mono = time.monotonic()
        with self._endpoint_health_lock:
            if (self._endpoint_health_cache is not None and self._endpoint_health_cache_ids == cache_ids
                    and now_mono < self._endpoint_health_expires):
                return dict(self._endpoint_health_cache)
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=3)).isoformat()
        enrolled = online = 0
        with self.connect() as db:
            for start in range(0, len(cache_ids), 500):
                ids = cache_ids[start:start + 500]
                placeholders = ",".join("?" for _ in ids)
                row = db.execute(f"""SELECT COUNT(*) AS enrolled,
                    COALESCE(SUM(CASE WHEN last_seen >= ? THEN 1 ELSE 0 END),0) AS online
                    FROM endpoint_devices WHERE sensor_id IN ({placeholders})""", (cutoff, *ids)).fetchone()
                enrolled += int(row["enrolled"])
                online += int(row["online"])
        result = {"enrolled": enrolled, "online": online}
        with self._endpoint_health_lock:
            self._endpoint_health_cache = result
            self._endpoint_health_cache_ids = cache_ids
            self._endpoint_health_expires = now_mono + max(1.0, ttl_seconds)
        return dict(result)

    def list_endpoint_devices(self, limit: int = 51, after_first_seen: str | None = None,
                              after_sensor_id: str | None = None) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 201))
        with self.connect() as db:
            if after_first_seen is not None and after_sensor_id is not None:
                rows = db.execute("""SELECT * FROM endpoint_devices
                    WHERE (first_seen,sensor_id) < (?,?)
                    ORDER BY first_seen DESC,sensor_id DESC LIMIT ?""",
                    (after_first_seen, after_sensor_id, limit)).fetchall()
            else:
                rows = db.execute("SELECT * FROM endpoint_devices ORDER BY first_seen DESC,sensor_id DESC LIMIT ?",
                                  (limit,)).fetchall()
        return [dict(row) for row in rows]

    def create_incident(self, detection: Detection, event_id: str = "", initial_action: str = "Observed",
                        initial_action_expires_at: str | None = None) -> dict[str, Any]:
        now = self.now()
        parts = initial_action.split("|", 3)
        operation = parts[1] if len(parts) == 4 and parts[0] == "PENDING" else ""
        actor = parts[3] if operation else ""
        with self.connect() as db:
            cursor = db.execute(
                """INSERT OR IGNORE INTO incidents(rule_id,event_id,title,severity,source_ip,actor_mac,target,evidence,
                   source_type,sensor_id,confidence,response_eligible,status,action,action_operation,action_actor,
                   action_expires_at,observed_at,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'OPEN',?,?,?,?,?,?,?)""",
                (detection.rule_id, event_id, detection.title, detection.severity, detection.source_ip, detection.actor_mac,
                 detection.target, detection.evidence, detection.source_type, detection.sensor_id,
                 detection.confidence, int(detection.response_eligible), initial_action, operation, actor,
                 initial_action_expires_at,
                 detection.observed_at.isoformat(), now, now),
            )
            if cursor.rowcount:
                incident_id = int(cursor.lastrowid)
                self._audit(db, incident_id, "Incident created", "detection-engine", now)
                if initial_action.startswith("PENDING|"):
                    self._audit(db, incident_id, "Automatic network-action intent persisted", "automatic-response", now)
                created = True
            else:
                row = db.execute("SELECT id FROM incidents WHERE sensor_id=? AND event_id=? AND rule_id=?",
                                 (detection.sensor_id, event_id, detection.rule_id)).fetchone()
                if row is None:
                    raise RuntimeError("Incident insert was ignored for an unknown constraint")
                incident_id = int(row["id"])
                created = False
        incident = self.get_incident(incident_id)
        incident["_created"] = created
        if created:
            self._invalidate_stats()
        return incident

    @staticmethod
    def _audit(db: sqlite3.Connection, incident_id: int | None, event: str, actor: str, when: str) -> None:
        db.execute("INSERT INTO audit_log(incident_id,event,actor,created_at) VALUES(?,?,?,?)",
                   (incident_id, event[:2000], actor[:120], when))

    def get_incident(self, incident_id: int) -> dict[str, Any]:
        with self.connect() as db:
            row = db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if row is None:
            raise KeyError(incident_id)
        return dict(row)

    def pending_response_actions(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM incidents WHERE action GLOB 'PENDING|*' ORDER BY id LIMIT 1000").fetchall()
        return [dict(row) for row in rows]

    def active_firewall_blocks(self, now: str | None = None) -> list[dict[str, Any]]:
        cutoff = now or self.now()
        with self.connect() as db:
            rows = db.execute(
                """SELECT * FROM incidents WHERE action_operation='block' AND action LIKE 'APPLIED:%'
                   AND action_expires_at>? AND source_ip IS NOT NULL ORDER BY id LIMIT 10000""", (cutoff,)
            ).fetchall()
        return [dict(row) for row in rows]

    def latest_active_firewall_block(self, source_ip: str, now: str | None = None) -> dict[str, Any] | None:
        cutoff = now or self.now()
        with self.connect() as db:
            row = db.execute(
                """SELECT * FROM incidents WHERE source_ip=? AND action_operation='block'
                   AND action LIKE 'APPLIED:%' AND action_expires_at>?
                   ORDER BY action_expires_at DESC,id DESC LIMIT 1""", (source_ip, cutoff)
            ).fetchone()
        return dict(row) if row else None

    def latest_firewall_block_expiry(self, source_ip: str, now: str | None = None) -> str | None:
        cutoff = now or self.now()
        with self.connect() as db:
            row = db.execute(
                """SELECT action_expires_at FROM incidents WHERE source_ip=? AND action_expires_at>?
                   AND ((action_operation='block' AND action LIKE 'APPLIED:%') OR action GLOB 'PENDING|block|*')
                   ORDER BY action_expires_at DESC,id DESC LIMIT 1""", (source_ip, cutoff)
            ).fetchone()
        return row["action_expires_at"] if row else None

    def cancel_pending_ip_unblocks(self, source_ip: str, actor: str = "response-reconciler") -> list[dict[str, Any]]:
        now = self.now()
        pattern = f"PENDING|unblock|{source_ip}|*"
        replacement = "CANCELLED: pending IP unblock superseded by a newer block intent"
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute("SELECT id FROM incidents WHERE source_ip=? AND action GLOB ? ORDER BY id",
                              (source_ip, pattern)).fetchall()
            incident_ids = [row["id"] for row in rows]
            for row in rows:
                db.execute("""UPDATE incidents SET action=?,action_operation='',action_actor=?,
                           action_expires_at=NULL,updated_at=? WHERE id=?""",
                           (replacement, actor, now, row["id"]))
                self._audit(db, row["id"], f"Action: {replacement}", actor, now)
            updated = [dict(row) for row in db.execute(
                "SELECT * FROM incidents WHERE id IN (" + ",".join("?" for _ in incident_ids) + ") ORDER BY id",
                incident_ids).fetchall()] if incident_ids else []
        self._invalidate_stats()
        return updated

    def stage_ip_unblock(self, source_ip: str, target_id: int, actor: str = "operator") -> list[dict[str, Any]]:
        now = self.now()
        intent = f"PENDING|unblock|{source_ip}|{actor}"
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute(
                """SELECT id FROM incidents WHERE id=? OR (source_ip=? AND
                   ((action_operation='block' AND action LIKE 'APPLIED:%') OR action GLOB 'PENDING|block|*'))
                   ORDER BY CASE WHEN id=? THEN 0 ELSE 1 END,id""", (target_id, source_ip, target_id)
            ).fetchall()
            for row in rows:
                db.execute("""UPDATE incidents SET action=?,action_operation='unblock',action_actor=?,
                           action_expires_at=NULL,updated_at=? WHERE id=?""",
                           (intent, actor, now, row["id"]))
                self._audit(db, row["id"], f"Action: {intent}", actor, now)
            updated = [dict(row) for row in db.execute(
                "SELECT * FROM incidents WHERE id IN (" + ",".join("?" for _ in rows) + ") ORDER BY id",
                [row["id"] for row in rows]).fetchall()] if rows else []
        self._invalidate_stats()
        return updated

    def complete_ip_unblock(self, source_ip: str, actor: str = "operator") -> list[dict[str, Any]]:
        now = self.now()
        intent = f"PENDING|unblock|{source_ip}|{actor}"
        result = "APPLIED: IP block removed by operator"
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute("SELECT id FROM incidents WHERE source_ip=? AND action=? ORDER BY id",
                              (source_ip, intent)).fetchall()
            incident_ids = [row["id"] for row in rows]
            for row in rows:
                db.execute("""UPDATE incidents SET action=?,action_operation='unblock',action_actor=?,
                           action_expires_at=NULL,updated_at=? WHERE id=?""",
                           (result, actor, now, row["id"]))
                self._audit(db, row["id"], f"Action: {result}", actor, now)
            updated = [dict(row) for row in db.execute(
                "SELECT * FROM incidents WHERE id IN (" + ",".join("?" for _ in incident_ids) + ") ORDER BY id",
                incident_ids).fetchall()] if incident_ids else []
        self._invalidate_stats()
        return updated

    def expired_firewall_blocks(self, now: str | None = None) -> list[dict[str, Any]]:
        cutoff = now or self.now()
        with self.connect() as db:
            rows = db.execute(
                """SELECT * FROM incidents WHERE action_operation='block' AND action LIKE 'APPLIED:%'
                   AND action_expires_at IS NOT NULL AND action_expires_at<=? ORDER BY id LIMIT 10000""", (cutoff,)
            ).fetchall()
        return [dict(row) for row in rows]

    def list_incidents(self, limit: int = 100, offset: int = 0, status: str | None = None) -> list[dict[str, Any]]:
        limit, offset = max(1, min(int(limit), 500)), max(0, min(int(offset), 10000))
        with self.connect() as db:
            if status:
                rows = db.execute("SELECT * FROM incidents WHERE status=? ORDER BY id DESC LIMIT ? OFFSET ?",
                                  (status, limit, offset)).fetchall()
            else:
                rows = db.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT ? OFFSET ?",
                                  (limit, offset)).fetchall()
        return [dict(row) for row in rows]

    def list_incidents_cursor(self, limit: int = 100, before_id: int | None = None,
                              status: str | None = None) -> tuple[list[dict[str, Any]], bool, int | None]:
        limit = max(1, min(int(limit), 500))
        before_id = int(before_id) if before_id is not None else None
        with self.connect() as db:
            if status and before_id is not None:
                rows = db.execute("SELECT * FROM incidents WHERE status=? AND id<? ORDER BY id DESC LIMIT ?",
                                  (status, before_id, limit + 1)).fetchall()
            elif status:
                rows = db.execute("SELECT * FROM incidents WHERE status=? ORDER BY id DESC LIMIT ?",
                                  (status, limit + 1)).fetchall()
            elif before_id is not None:
                rows = db.execute("SELECT * FROM incidents WHERE id<? ORDER BY id DESC LIMIT ?",
                                  (before_id, limit + 1)).fetchall()
            else:
                rows = db.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit + 1,)).fetchall()
        has_more = len(rows) > limit
        items = [dict(row) for row in rows[:limit]]
        next_before_id = int(items[-1]["id"]) if has_more and items else None
        return items, has_more, next_before_id

    def update_incident(self, incident_id: int, *, status: str | None = None,
                        action: str | None = None, action_operation: str | None = None,
                        action_actor: str | None = None, action_expires_at: str | None = None,
                        actor: str = "operator") -> dict[str, Any]:
        now = self.now()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT status, action, action_operation, action_actor, action_expires_at "
                             "FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if row is None:
                raise KeyError(incident_id)
            current = row["status"]
            next_status = status or current
            allowed = {"OPEN": {"OPEN", "ACKNOWLEDGED", "CLOSED"},
                       "ACKNOWLEDGED": {"ACKNOWLEDGED", "CLOSED"},
                       "CLOSED": {"CLOSED"}}
            if next_status not in allowed.get(current, set()):
                raise ValueError(f"Invalid incident transition: {current} -> {next_status}")
            next_action = (action if action is not None else row["action"])[:2000]
            next_operation = row["action_operation"] if action is None else (action_operation or "")
            next_actor = row["action_actor"] if action is None else (action_actor or actor)
            next_expiry = row["action_expires_at"] if action is None else action_expires_at
            if action is not None and action.startswith("PENDING|") and action_operation is None:
                parts = action.split("|", 3)
                if len(parts) == 4:
                    next_operation, next_actor = parts[1], parts[3]
            db.execute("""UPDATE incidents SET status=?,action=?,action_operation=?,action_actor=?,
                       action_expires_at=?,updated_at=? WHERE id=?""",
                       (next_status, next_action, next_operation, next_actor, next_expiry, now, incident_id))
            changes = []
            if next_status != current:
                changes.append(f"Status changed to {next_status}")
            if action is not None:
                changes.append(f"Action: {next_action}")
            if changes:
                self._audit(db, incident_id, "; ".join(changes), actor, now)
        result = self.get_incident(incident_id)
        self._invalidate_stats()
        return result

    def audit(self, incident_id: int | None = None, limit: int = 500) -> list[dict[str, Any]]:
        with self.connect() as db:
            if incident_id is None:
                rows = db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (max(1, min(limit, 1000)),)).fetchall()
            else:
                rows = db.execute("SELECT * FROM audit_log WHERE incident_id=? ORDER BY id DESC LIMIT ?",
                                  (incident_id, max(1, min(limit, 1000)))).fetchall()
        return [dict(row) for row in rows]

    def stats(self) -> dict[str, int]:
        now = time.monotonic()
        with self._stats_lock:
            if self._stats_cache is not None and now < self._stats_expires:
                return dict(self._stats_cache)
            with self.connect() as db:
                row = db.execute("""SELECT COUNT(*) total,
                    SUM(CASE WHEN status!='CLOSED' THEN 1 ELSE 0 END) active,
                    SUM(CASE WHEN severity IN ('HIGH','CRITICAL') AND status!='CLOSED' THEN 1 ELSE 0 END) high,
                    SUM(CASE WHEN action LIKE 'APPLIED:%' AND status!='CLOSED' THEN 1 ELSE 0 END) applied,
                    SUM(CASE WHEN status='OPEN' THEN 1 ELSE 0 END) open,
                    SUM(CASE WHEN status='ACKNOWLEDGED' THEN 1 ELSE 0 END) acknowledged,
                    SUM(CASE WHEN status='CLOSED' THEN 1 ELSE 0 END) closed
                    FROM incidents""").fetchone()
            self._stats_cache = {key: int(row[key] or 0) for key in
                                 ("total", "active", "high", "applied", "open", "acknowledged", "closed")}
            self._stats_expires = now + 2.0
            return dict(self._stats_cache)

    def log_audit(self, incident_id: int | None, event: str, actor: str = "system") -> None:
        now = self.now()
        with self.connect() as db:
            self._audit(db, incident_id, event, actor, now)

    def enforce_retention(self, incident_days: int, receipt_hours: int) -> dict[str, int]:
        now = datetime.now(timezone.utc)
        incident_cutoff = (now - timedelta(days=max(1, incident_days))).isoformat()
        receipt_cutoff = (now - timedelta(hours=max(1, receipt_hours))).isoformat()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM audit_log WHERE incident_id IN (SELECT id FROM incidents WHERE created_at < ?)", (incident_cutoff,))
            incidents = db.execute("DELETE FROM incidents WHERE created_at < ?", (incident_cutoff,)).rowcount
            receipts = db.execute("DELETE FROM event_receipts WHERE received_at < ?", (receipt_cutoff,)).rowcount
            audit = db.execute("DELETE FROM audit_log WHERE created_at < ?", (incident_cutoff,)).rowcount
        if incidents:
            self._invalidate_stats()
        return {"incidents_deleted": incidents, "receipts_deleted": receipts, "audit_deleted": audit}
