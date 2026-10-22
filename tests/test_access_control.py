from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi.testclient import TestClient

from app.config import Settings
from app.events import Detection
from app.main import create_app

OPERATOR = "break-glass-operator-token-at-least-32-characters"
SENSOR = "local-development-sensor-token-at-least-32-chars"
VIEWER = "viewer-account-token-at-least-32-characters-xx"
ANALYST = "analyst-account-token-at-least-32-characters-x"
RESPONDER = "responder-account-token-at-least-32-characte"


def config(tmp_path, **kwargs):
    values = {
        "operator_token": OPERATOR,
        "operator_users": {
            "vera": {"token": VIEWER, "role": "viewer"},
            "amir": {"token": ANALYST, "role": "analyst"},
            "rhea": {"token": RESPONDER, "role": "responder"},
        },
        "sensor_tokens": {"edge-1": SENSOR},
        "sensor_source_types": {"edge-1": ("network",)},
        "database": str(tmp_path / "cw.sqlite3"),
        "internal_cidrs": ("10.0.0.0/8",),
        "auth_max_attempts": 2,
        "auth_lockout_seconds": 120,
        "port_scan_threshold": 2,
    }
    values.update(kwargs)
    return Settings(**values)


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def detection(**overrides) -> Detection:
    values = {
        "rule_id": "PORT_SCAN",
        "title": "TCP port-scan pattern",
        "severity": "HIGH",
        "source_ip": "203.0.113.9",
        "target": "10.0.5.20",
        "evidence": "3 distinct destination ports within 3s",
        "observed_at": datetime.now(timezone.utc),
        "source_type": "network",
        "sensor_id": "edge-1",
    }
    values.update(overrides)
    return Detection(**values)


def wait_for(predicate, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def test_operator_roles_are_enforced_and_audited_per_person(tmp_path):
    app = create_app(config(tmp_path))
    with TestClient(app) as client:
        db = app.state.database
        incident = db.create_incident(detection())

        assert client.get("/api/incidents", headers=bearer(VIEWER)).status_code == 200
        denied = client.post(f"/api/incidents/{incident['id']}/acknowledge", headers=bearer(VIEWER))
        assert denied.status_code == 403

        assert client.post(f"/api/incidents/{incident['id']}/acknowledge",
                           headers=bearer(ANALYST)).status_code == 200
        audit = client.get(f"/api/incidents/{incident['id']}/audit", headers=bearer(VIEWER)).json()
        assert audit[0]["actor"] == "amir"

        blocked = client.post(f"/api/incidents/{incident['id']}/block", headers=bearer(ANALYST))
        assert blocked.status_code == 403
        assert client.post(f"/api/incidents/{incident['id']}/block",
                           headers=bearer(RESPONDER)).status_code != 403

        verified = client.post("/api/auth/verify", headers=bearer(ANALYST)).json()
        assert verified["username"] == "amir" and verified["role"] == "analyst"
        assert "triage" in verified["permissions"] and "respond" not in verified["permissions"]


def test_identity_map_is_admin_only_and_enriches_incident_reads(tmp_path):
    app = create_app(config(tmp_path))
    with TestClient(app) as client:
        db = app.state.database
        incident = db.create_incident(detection(source_ip="10.20.1.7", target="10.20.1.4"))

        assert client.put("/api/identity/10.20.1.7", json={"owner": "Nadia", "asset": "FIN-WS-021",
                                                           "location": "Hostel C / port 4"},
                          headers=bearer(VIEWER)).status_code == 403
        assert client.put("/api/identity/not-an-ip", json={"owner": "x"},
                          headers=bearer(OPERATOR)).status_code == 422
        created = client.put("/api/identity/10.20.1.7", json={"owner": "Nadia", "asset": "FIN-WS-021",
                                                               "location": "Hostel C / port 4"},
                             headers=bearer(OPERATOR))
        assert created.status_code == 200 and created.json()["entry"]["owner"] == "Nadia"

        listed = client.get("/api/incidents", headers=bearer(VIEWER)).json()
        assert listed[0]["source_identity"]["asset"] == "FIN-WS-021"
        assert listed[0]["source_identity"]["location"] == "Hostel C / port 4"
        detail = client.get(f"/api/incidents/{incident['id']}", headers=bearer(VIEWER)).json()
        assert detail["mitre"]["technique_id"] == "T1046"
        assert detail["mitre"]["tactic"] == "Discovery"

        assert client.delete("/api/identity/10.20.1.7", headers=bearer(OPERATOR)).status_code == 200
        assert client.get("/api/incidents", headers=bearer(VIEWER)).json()[0]["source_identity"] is None


def test_suppressions_match_rule_and_entity_expire_and_validate_input(tmp_path):
    app = create_app(config(tmp_path))
    with TestClient(app) as client:
        db = app.state.database
        body = {"rule_id": "PORT_SCAN", "match_field": "source_ip", "match_value": "203.0.113.9",
                "reason": "authorized lab scanner", "duration_minutes": 60}
        assert client.post("/api/suppressions", json=body, headers=bearer(VIEWER)).status_code == 403
        assert client.post("/api/suppressions", json={**body, "match_value": "not-an-ip"},
                           headers=bearer(ANALYST)).status_code == 422
        created = client.post("/api/suppressions", json=body, headers=bearer(ANALYST))
        assert created.status_code == 200

        matched = db.suppression_for(detection())
        assert matched is not None and matched["reason"] == "authorized lab scanner"
        assert db.suppression_for(detection(rule_id="AUTH_FAILURE")) is None
        assert db.suppression_for(detection(source_ip="198.51.100.7")) is None

        db.add_suppression("AUTH_FAILURE", "source_ip", "198.51.100.7", "expired fixture", "amir",
                           (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat())
        assert all(row["rule_id"] != "AUTH_FAILURE" for row in db.list_suppressions())
        assert client.delete(f"/api/suppressions/{matched['id']}", headers=bearer(ANALYST)).status_code == 200
        assert db.suppression_for(detection()) is None


def test_suppression_stops_new_incidents_end_to_end(tmp_path):
    app = create_app(config(tmp_path))
    sensor_headers = {"X-Sensor-ID": "edge-1", "Authorization": f"Bearer {SENSOR}"}

    def batch(src: str, dst: str, ports: range):
        now = datetime.now(timezone.utc).isoformat()
        return {"events": [{"sensor_id": "edge-1", "source_type": "network", "event_type": "network.tcp.syn",
                            "event_id": str(uuid4()), "src_ip": src, "dst_ip": dst, "dst_port": port,
                            "observed_at": now, "protocol": "tcp"} for port in ports]}

    with TestClient(app) as client:
        db = app.state.database
        assert client.post("/api/v1/events", json=batch("203.0.113.9", "10.0.5.20", range(21, 24)),
                           headers=sensor_headers).status_code == 202
        assert wait_for(lambda: db.stats()["total"] == 1)

        client.post("/api/suppressions", json={"rule_id": "PORT_SCAN", "match_field": "source_ip",
                                               "match_value": "203.0.113.9", "reason": "lab scanner"},
                    headers=bearer(ANALYST))
        assert client.post("/api/v1/events", json=batch("203.0.113.9", "10.0.5.21", range(31, 34)),
                           headers=sensor_headers).status_code == 202
        time.sleep(0.5)
        assert db.stats()["total"] == 1


def test_auth_verify_throttles_repeated_failed_attempts(tmp_path):
    app = create_app(config(tmp_path))
    with TestClient(app) as client:
        wrong = bearer("wrong-token-wrong-token-wrong-token-xxxx")
        assert client.post("/api/auth/verify", headers=wrong).status_code == 401
        assert client.post("/api/auth/verify", headers=wrong).status_code == 401
        blocked = client.post("/api/auth/verify", headers=bearer(OPERATOR))
        assert blocked.status_code == 429
        assert int(blocked.headers["Retry-After"]) >= 1
