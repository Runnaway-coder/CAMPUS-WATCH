from __future__ import annotations

import sqlite3
import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.config import Settings, packet_sensor_id
from app.database import Database
from app.detection import DetectorEngine, _WindowStore
from app.events import Detection, TelemetryEvent
from app.main import create_app
from app.pipeline import EventPipeline

OPERATOR = "local-development-operator-token-at-least-32-chars"
SENSOR = "local-development-sensor-token-at-least-32-chars"


def config(tmp_path, **kwargs):
    values = {"operator_token": OPERATOR, "sensor_tokens": {"edge-1": SENSOR},
              "sensor_source_types": {"edge-1": ("network",)},
              "database": str(tmp_path / "cw.sqlite3"), "internal_cidrs": ("10.0.0.0/8",),
              "incident_retention_days": 180}
    values.update(kwargs)
    return Settings(**values)


def event(sensor="edge-1", kind="network.tcp.syn", **kwargs):
    values = {"sensor_id": sensor, "source_type": "network", "event_type": kind,
              "observed_at": datetime.now(timezone.utc)}
    values.update(kwargs)
    return TelemetryEvent(**values)


def test_event_contract_rejects_malformed_and_unknown():
    with pytest.raises(ValueError):
        TelemetryEvent(sensor_id="edge", source_type="ndr", event_type="network.tcp.syn", src_ip="not-ip")
    with pytest.raises(ValueError):
        TelemetryEvent(sensor_id="edge", source_type="ndr", event_type="private.custom")
    with pytest.raises(ValueError):
        TelemetryEvent(sensor_id="edge", source_type="ndr", event_type="security.alert",
                       observed_at=datetime.now(), metadata={})
    with pytest.raises(ValueError):
        TelemetryEvent.model_validate({**event().model_dump(mode="json"), "schema_version": "2.0"})


def test_event_contract_normalizes_timezone_and_mac():
    value = TelemetryEvent(sensor_id="edge", source_type="endpoint", event_type="endpoint.auth.failure",
                           src_ip="2001:db8::1", src_mac="AA-BB-CC-DD-EE-FF")
    assert value.observed_at.utcoffset() == timedelta(0)
    assert value.src_ip == "2001:db8::1" and value.src_mac == "aa:bb:cc:dd:ee:ff"


def test_port_scan_threshold_is_unique_ports_and_not_auto_response_eligible():
    cfg = Settings(port_scan_threshold=3, state_capacity=1024, internal_cidrs=("10.0.0.0/8",))
    detector = DetectorEngine(cfg)
    now = datetime.now(timezone.utc)
    observations = [event(src_ip="8.8.8.8", dst_ip="10.1.1.1", dst_port=port,
                         observed_at=now + timedelta(milliseconds=i))
                    for i, port in zip((0, 10, 20, 30), (20, 21, 22, 23))]
    assert detector.observe(observations[0]) == []
    assert detector.observe(observations[1]) == []
    found = detector.observe(observations[2])
    assert len(found) == 1 and found[0].rule_id == "PORT_SCAN"
    assert found[0].response_eligible is False
    assert detector.observe(observations[3]) == []  # cooldown


def test_port_scan_inside_internal_network_is_not_response_eligible():
    detector = DetectorEngine(Settings(port_scan_threshold=2, internal_cidrs=("10.0.0.0/8",)))
    now = datetime.now(timezone.utc)
    detector.observe(event(src_ip="10.1.1.2", dst_ip="10.2.2.2", dst_port=80, observed_at=now))
    hit = detector.observe(event(src_ip="10.1.1.2", dst_ip="10.2.2.2", dst_port=81,
                                 observed_at=now + timedelta(milliseconds=5)))[0]
    assert not hit.response_eligible


def test_window_store_bounds_hot_keys_and_maintains_incremental_sum():
    store = _WindowStore(capacity=2, max_events_per_key=3, max_total_events=4)
    key = ("flow", "same-source", "same-target")
    for stamp, value in ((1, 3), (2, 4), (3, 5), (4, 6)):
        events, running_total = store.append(key, stamp, 30, value, sum_value=True)
    assert len(events) == 3 and running_total == 15
    events, running_total = store.append(key, 40, 5, 7, sum_value=True)
    assert len(events) == 1 and running_total == 7

    store.append(("other", "1"), 40, 30, 1)
    store.append(("other", "2"), 40, 30, 1)
    assert len(store.data) <= 2 and store.total_events <= 4


def test_arp_conflict_never_attributes_claimed_ip_as_attacker():
    detector = DetectorEngine(Settings())
    now = datetime.now(timezone.utc)
    first = event(event_type="network.arp.claim", src_ip="10.0.0.1", src_mac="aa:aa:aa:aa:aa:aa", observed_at=now)
    second = event(event_type="network.arp.claim", src_ip="10.0.0.1", src_mac="bb:bb:bb:bb:bb:bb", observed_at=now + timedelta(seconds=1))
    assert detector.observe(first) == []
    alert = detector.observe(second)[0]
    assert alert.rule_id == "ARP_CONFLICT"
    assert alert.source_ip is None and alert.actor_mac == "bb:bb:bb:bb:bb:bb"
    assert not alert.response_eligible


def test_detector_state_isolated_by_sensor_vantage():
    detector = DetectorEngine(Settings(port_scan_threshold=2, dns_query_threshold_per_minute=1,
        dns_payload_threshold_bytes=200, exfil_threshold_bytes=100, internal_cidrs=("10.0.0.0/8",)))
    now = datetime.now(timezone.utc)
    assert detector.observe(event(sensor="edge-1", src_ip="8.8.8.8", dst_ip="10.1.1.1",
                                  dst_port=80, observed_at=now)) == []
    assert detector.observe(event(sensor="edge-2", src_ip="8.8.8.8", dst_ip="10.1.1.1",
                                  dst_port=81, observed_at=now + timedelta(milliseconds=1))) == []
    port_scan = detector.observe(event(sensor="edge-1", src_ip="8.8.8.8", dst_ip="10.1.1.1",
                                       dst_port=81, observed_at=now + timedelta(milliseconds=2)))
    assert len(port_scan) == 1 and port_scan[0].sensor_id == "edge-1"

    def dns(sensor, stamp):
        return event(sensor=sensor, event_type="network.dns.query", src_ip="10.1.0.2",
                     dst_ip="10.1.0.53", query_name="example.test", payload_bytes=20,
                     observed_at=stamp)
    assert detector.observe(dns("edge-1", now)) == []
    assert detector.observe(dns("edge-2", now + timedelta(milliseconds=1))) == []
    assert detector.observe(dns("edge-1", now + timedelta(milliseconds=2)))[0].sensor_id == "edge-1"

    def arp(sensor, mac, stamp):
        return event(sensor=sensor, event_type="network.arp.claim", src_ip="10.0.0.1",
                     src_mac=mac, observed_at=stamp)
    assert detector.observe(arp("edge-1", "aa:aa:aa:aa:aa:aa", now)) == []
    assert detector.observe(arp("edge-2", "bb:bb:bb:bb:bb:bb", now + timedelta(milliseconds=1))) == []
    assert detector.observe(arp("edge-1", "cc:cc:cc:cc:cc:cc", now + timedelta(milliseconds=2)))[0].sensor_id == "edge-1"

    def flow(sensor, stamp):
        return event(sensor=sensor, event_type="network.tcp.flow", src_ip="10.1.0.2",
                     dst_ip="203.0.113.2", bytes_out=60, observed_at=stamp)
    assert detector.observe(flow("edge-1", now)) == []
    assert detector.observe(flow("edge-2", now + timedelta(milliseconds=1))) == []
    assert detector.observe(flow("edge-1", now + timedelta(milliseconds=2)))[0].sensor_id == "edge-1"

    def deauth(sensor):
        return event(sensor=sensor, event_type="wireless.deauth", src_mac="aa:bb:cc:dd:ee:ff",
                     dst_mac="11:22:33:44:55:66", observed_at=now)
    assert detector.observe(deauth("edge-1"))[0].sensor_id == "edge-1"
    assert detector.observe(deauth("edge-2"))[0].sensor_id == "edge-2"


def test_dns_and_external_flow_rules_need_real_normalized_events():
    detector = DetectorEngine(Settings(dns_payload_threshold_bytes=20, exfil_threshold_bytes=100,
                                       internal_cidrs=("10.0.0.0/8",)))
    now = datetime.now(timezone.utc)
    dns = event(event_type="network.dns.query", src_ip="10.1.0.2", dst_ip="10.1.0.53",
                query_name="long.example", payload_bytes=30, observed_at=now)
    assert detector.observe(dns)[0].rule_id == "DNS_ANOMALY"
    flow = event(event_type="network.tcp.flow", src_ip="10.1.0.2", dst_ip="203.0.113.2",
                 bytes_out=101, observed_at=now)
    assert detector.observe(flow)[0].rule_id == "EGRESS_VOLUME"


def test_only_verified_endpoint_auth_failures_may_be_response_eligible():
    detector = DetectorEngine(Settings(auth_failure_threshold=2, internal_cidrs=("10.0.0.0/8",),
                                       trusted_response_sensor_ids=("edge-1",)))
    now = datetime.now(timezone.utc)
    forged_event = event(sensor="untrusted-edge", event_type="endpoint.auth.failure",
                         source_type="identity", src_ip="8.8.8.8", observed_at=now)
    trusted_event = event(sensor="edge-1", event_type="endpoint.auth.failure",
                          source_type="identity", src_ip="8.8.8.8", observed_at=now + timedelta(seconds=1))
    trusted_repeat = event(sensor="edge-1", event_type="endpoint.auth.failure",
                           source_type="identity", src_ip="8.8.8.8", observed_at=now + timedelta(seconds=2))
    assert detector.observe(forged_event) == []
    assert detector.observe(trusted_event) == []
    result = detector.observe(trusted_repeat)
    assert len(result) == 1 and result[0].response_eligible is True


def test_windows_local_auth_failures_are_grouped_but_never_response_eligible():
    detector = DetectorEngine(Settings(auth_failure_threshold=2, internal_cidrs=("10.0.0.0/8",),
                                       trusted_response_sensor_ids=("edge-1",)))
    now = datetime.now(timezone.utc)
    first = event(sensor="edge-1", event_type="endpoint.auth.failure", source_type="endpoint-agent",
                  src_ip=None, metadata={"target_user": "Administrator", "hostname": "WS-17"}, observed_at=now)
    second = event(sensor="edge-1", event_type="endpoint.auth.failure", source_type="endpoint-agent",
                   src_ip=None, metadata={"target_user": "administrator", "hostname": "WS-17"},
                   observed_at=now + timedelta(seconds=1))
    other_sensor = event(sensor="edge-other", event_type="endpoint.auth.failure", source_type="endpoint-agent",
                         src_ip=None, metadata={"target_user": "Administrator", "hostname": "WS-17"},
                         observed_at=now + timedelta(seconds=2))
    assert detector.observe(first) == []
    result = detector.observe(second)
    assert len(result) == 1
    assert result[0].rule_id == "AUTH_FAILURE" and result[0].source_ip is None
    assert result[0].target == "WS-17" and result[0].response_eligible is False
    assert detector.observe(other_sensor) == []
    remote_first = event(sensor="edge-1", event_type="endpoint.auth.failure", source_type="endpoint-agent",
                         src_ip="8.8.8.8", metadata={"target_user": "service-account", "hostname": "WS-17"},
                         observed_at=now + timedelta(seconds=3))
    remote_second = event(sensor="edge-1", event_type="endpoint.auth.failure", source_type="endpoint-agent",
                          src_ip="8.8.8.8", metadata={"target_user": "service-account", "hostname": "WS-17"},
                          observed_at=now + timedelta(seconds=4))
    assert detector.observe(remote_first) == []
    remote_result = detector.observe(remote_second)
    assert len(remote_result) == 1 and remote_result[0].source_ip == "8.8.8.8"
    assert remote_result[0].response_eligible is False
    endpoint_first = event(sensor="edge-1", event_type="endpoint.auth.failure", source_type="endpoint",
                           src_ip="8.8.8.8", metadata={"target_user": "service-account", "hostname": "WS-17"},
                           observed_at=now + timedelta(seconds=5))
    endpoint_second = event(sensor="edge-1", event_type="endpoint.auth.failure", source_type="endpoint",
                            src_ip="8.8.8.8", metadata={"target_user": "service-account", "hostname": "WS-17"},
                            observed_at=now + timedelta(seconds=6))
    assert detector.observe(endpoint_first) == []
    endpoint_result = detector.observe(endpoint_second)
    assert len(endpoint_result) == 1 and endpoint_result[0].response_eligible is False


def test_database_idempotency_atomic_status_and_audit(tmp_path):
    from app.events import Detection
    db = Database(str(tmp_path / "db.sqlite3"))
    db.initialize()
    now = datetime.now(timezone.utc)
    assert db.claim_event("edge-1", "event-1")
    assert not db.claim_event("edge-1", "event-1")
    detection = Detection("TEST", "Test", "HIGH", "198.51.100.2", "10.0.0.1", "evidence", now,
                          "network", "edge-1", confidence=.9, response_eligible=True)
    assert db.stats()["total"] == 0
    incident = db.create_incident(detection, "durable-event-1")
    assert incident["_created"] is True
    replay = db.create_incident(detection, "durable-event-1")
    assert replay["_created"] is False and replay["id"] == incident["id"]
    assert db.stats()["total"] == 1
    assert db.update_incident(incident["id"], status="ACKNOWLEDGED")["status"] == "ACKNOWLEDGED"
    assert db.update_incident(incident["id"], status="CLOSED")["status"] == "CLOSED"
    assert db.stats()["active"] == 0
    with pytest.raises(ValueError):
        db.update_incident(incident["id"], status="OPEN")
    assert len(db.audit(incident["id"])) == 3


def test_auto_response_intent_is_atomic_with_incident(tmp_path):
    from app.events import Detection

    db = Database(str(tmp_path / "response-intent.sqlite3"))
    db.initialize()
    detection = Detection("AUTH_FAILURE", "Repeated auth failures", "HIGH", "8.8.8.8", "ssh",
                          "evidence", datetime.now(timezone.utc), "identity", "identity-1",
                          confidence=.95, response_eligible=True)
    incident = db.create_incident(detection, "event-response-1", "PENDING|block|8.8.8.8|automatic-response")
    assert incident["action"] == "PENDING|block|8.8.8.8|automatic-response"
    assert incident["action_operation"] == "block"
    assert incident["action_actor"] == "automatic-response"
    assert incident["action_expires_at"] is None
    pending = db.pending_response_actions()
    assert [row["id"] for row in pending] == [incident["id"]]
    assert any("intent persisted" in row["event"].lower() for row in db.audit(incident["id"]))


def test_firewall_block_expiry_is_durable_and_indexed(tmp_path):
    from app.events import Detection

    db = Database(str(tmp_path / "block-expiry.sqlite3"))
    db.initialize()
    detection = Detection("AUTH_FAILURE", "Repeated auth failures", "HIGH", "8.8.8.8", "ssh",
                          "evidence", datetime.now(timezone.utc), "identity", "edge-1",
                          confidence=.95, response_eligible=True)
    incident = db.create_incident(detection, "event-block-expiry")
    expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
    db.update_incident(incident["id"], action="APPLIED: test block", action_operation="block",
                       action_actor="operator", action_expires_at=expires, actor="operator")
    assert [row["id"] for row in db.active_firewall_blocks()] == [incident["id"]]
    assert db.expired_firewall_blocks() == []
    expired_at = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    db.update_incident(incident["id"], action="APPLIED: expired test block", action_operation="block",
                       action_actor="operator", action_expires_at=expired_at, actor="operator")
    assert db.active_firewall_blocks() == []
    assert [row["id"] for row in db.expired_firewall_blocks()] == [incident["id"]]


def test_pending_firewall_action_recovers_after_database_write_failure(tmp_path, monkeypatch):
    from app.database import Database as DatabaseClass
    from app.events import Detection
    from app.firewall import ActionResult

    app = create_app(config(tmp_path, firewall_enabled=True, firewall_dry_run=False,
                            allowlist_cidrs=("10.0.0.0/8",)))
    db = app.state.database
    db.initialize()
    detection = Detection("MANUAL_TEST", "Pending action test", "HIGH", "8.8.8.8", "host",
                          "evidence", datetime.now(timezone.utc), "identity", "edge-1",
                          confidence=.9, response_eligible=True)
    incident = db.create_incident(detection, "event-pending-recovery")
    db.update_incident(incident["id"], action="PENDING|block|8.8.8.8|operator", actor="operator")

    calls = []
    monkeypatch.setattr("app.main.FirewallAdapter.initialize",
                        lambda _self: ActionResult("APPLIED", "verified"))

    def block_after_durable_expiry(_self, address, timeout_seconds=None):
        pending = db.get_incident(incident["id"])
        assert pending["action"].startswith("PENDING|")
        assert pending["action_expires_at"] is not None
        calls.append((address, timeout_seconds))
        return ActionResult("APPLIED", "APPLIED: verified by recovery test", "nft test")

    monkeypatch.setattr("app.main.FirewallAdapter.block", block_after_durable_expiry)
    original_update = DatabaseClass.update_incident
    should_fail = {"value": True}

    def fail_final_write_once(self, incident_id, **kwargs):
        if kwargs.get("action", "").startswith("APPLIED:") and should_fail["value"]:
            should_fail["value"] = False
            raise sqlite3.OperationalError("simulated database failure after firewall apply")
        return original_update(self, incident_id, **kwargs)

    monkeypatch.setattr(DatabaseClass, "update_incident", fail_final_write_once)
    with TestClient(app):
        pending = db.get_incident(incident["id"])
        assert pending["action"].startswith("PENDING|")
        assert pending["action_expires_at"] is not None
        persisted_expiry = pending["action_expires_at"]

    monkeypatch.setattr(DatabaseClass, "update_incident", original_update)
    with TestClient(app):
        recovered = db.get_incident(incident["id"])
        assert recovered["action"].startswith("APPLIED:")
        assert recovered["action_expires_at"] == persisted_expiry
        assert db.pending_response_actions() == []
    assert len(calls) == 2 and all(call[0] == "8.8.8.8" and 1 <= call[1] <= 600 for call in calls)


def test_startup_restores_active_firewall_block_for_remaining_ttl(tmp_path, monkeypatch):
    from app.events import Detection
    from app.firewall import ActionResult

    cfg = config(tmp_path, firewall_enabled=True, firewall_dry_run=False,
                 allowlist_cidrs=("10.0.0.0/8",))
    app = create_app(cfg)
    db = app.state.database
    db.initialize()
    detection = Detection("MANUAL_TEST", "Persistent block test", "HIGH", "8.8.8.8", "host",
                          "evidence", datetime.now(timezone.utc), "identity", "edge-1",
                          confidence=.9, response_eligible=True)
    incident = db.create_incident(detection, "event-restart-block")
    expiry = (datetime.now(timezone.utc) + timedelta(minutes=3)).isoformat()
    db.update_incident(incident["id"], action="APPLIED: previous live block",
                       action_operation="block", action_actor="operator",
                       action_expires_at=expiry, actor="operator")
    calls = []

    monkeypatch.setattr("app.main.FirewallAdapter.initialize",
                        lambda _self: ActionResult("APPLIED", "verified"))
    monkeypatch.setattr("app.main.FirewallAdapter.block", lambda _self, address, timeout_seconds=None: (
        calls.append((address, timeout_seconds)) or ActionResult("APPLIED", "APPLIED: restored")
    ))
    with TestClient(app):
        restored = db.get_incident(incident["id"])
        assert "Restored live block" in restored["action"]
        assert restored["action_expires_at"] == expiry
        assert restored["action_operation"] == "block"
    assert len(calls) == 1 and calls[0][0] == "8.8.8.8"
    assert 1 < calls[0][1] <= 180


def test_concurrent_block_unblock_actions_are_serialized(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from app.events import Detection
    from app.firewall import ActionResult

    cfg = config(tmp_path, firewall_enabled=True, firewall_dry_run=False,
                 allowlist_cidrs=("10.0.0.0/8",))
    app = create_app(cfg)
    db = app.state.database
    db.initialize()
    detection = Detection("MANUAL_TEST", "Concurrent action test", "HIGH", "8.8.8.8", "host",
                          "evidence", datetime.now(timezone.utc), "identity", "edge-1",
                          confidence=.9, response_eligible=True)
    incident = db.create_incident(detection, "event-concurrent-action")
    block_entered, release_block, unblock_attempting = Event(), Event(), Event()
    calls = []

    def block(_self, address, timeout_seconds=None):
        pending = db.get_incident(incident["id"])
        remaining = int((datetime.fromisoformat(pending["action_expires_at"])
                         - datetime.now(timezone.utc)).total_seconds())
        assert timeout_seconds is not None and 0 < timeout_seconds <= remaining
        calls.append(("block", address))
        block_entered.set()
        assert release_block.wait(3)
        return ActionResult("APPLIED", "block test")

    def unblock(_self, address):
        calls.append(("unblock", address))
        return ActionResult("APPLIED", "unblock test")

    monkeypatch.setattr("app.main.FirewallAdapter.initialize",
                        lambda _self: ActionResult("APPLIED", "verified"))
    monkeypatch.setattr("app.main.FirewallAdapter.block", block)
    monkeypatch.setattr("app.main.FirewallAdapter.unblock", unblock)
    headers = {"Authorization": f"Bearer {OPERATOR}"}
    with TestClient(app) as client, ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(client.post, f"/api/incidents/{incident['id']}/block", headers=headers)
        assert block_entered.wait(2)

        def post_unblock():
            unblock_attempting.set()
            return client.post(f"/api/incidents/{incident['id']}/unblock", headers=headers)

        second = pool.submit(post_unblock)
        assert unblock_attempting.wait(2)
        time.sleep(.05)
        release_block.set()
        first_response = first.result(timeout=5)
        second_response = second.result(timeout=5)
    assert first_response.status_code == 200 and second_response.status_code == 200
    assert calls == [("block", "8.8.8.8"), ("unblock", "8.8.8.8")]
    final = db.get_incident(incident["id"])
    assert final["action"] == "APPLIED: unblock test"
    assert final["action_operation"] == "unblock" and final["action_expires_at"] is None


def test_active_blocks_for_same_ip_reconcile_to_latest_expiry(tmp_path, monkeypatch):
    from app.events import Detection
    from app.firewall import ActionResult

    cfg = config(tmp_path, firewall_enabled=True, firewall_dry_run=False,
                 allowlist_cidrs=("10.0.0.0/8",), block_minutes=1)
    app = create_app(cfg)
    db = app.state.database
    db.initialize()
    detection = Detection("MANUAL_TEST", "Duplicate-IP block test", "HIGH", "8.8.8.8", "host",
                          "evidence", datetime.now(timezone.utc), "identity", "edge-1",
                          confidence=.9, response_eligible=True)
    incident_ids = []
    expiries = []
    for event_id, seconds in (("event-longer-expiry", 120), ("event-shorter-expiry", 30)):
        incident = db.create_incident(detection, event_id)
        expires = (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()
        incident_ids.append(incident["id"])
        expiries.append(expires)
        db.update_incident(incident["id"], action="APPLIED: previous live block",
                           action_operation="block", action_actor="operator",
                           action_expires_at=expires, actor="operator")

    calls = []
    monkeypatch.setattr("app.main.FirewallAdapter.initialize",
                        lambda _self: ActionResult("APPLIED", "verified"))
    monkeypatch.setattr("app.main.FirewallAdapter.block", lambda _self, address, timeout_seconds=None: (
        calls.append((address, timeout_seconds)) or ActionResult("APPLIED", "APPLIED: already present; refreshed")
    ))
    unblocks = []
    monkeypatch.setattr("app.main.FirewallAdapter.unblock", lambda _self, address: (
        unblocks.append(address) or ActionResult("APPLIED", "APPLIED: block removed")
    ))
    headers = {"Authorization": f"Bearer {OPERATOR}"}
    with TestClient(app) as client:
        assert len(calls) == 1 and calls[0][0] == "8.8.8.8"
        assert 100 <= calls[0][1] <= 120
        block_response = client.post(f"/api/incidents/{incident_ids[1]}/block", headers=headers)
        assert block_response.status_code == 200
        assert block_response.json()["incident"]["action_expires_at"] == max(expiries)
        assert 100 <= calls[1][1] <= 120
        unblock_response = client.post(f"/api/incidents/{incident_ids[1]}/unblock", headers=headers)
        assert unblock_response.status_code == 200
        assert all(db.get_incident(incident_id)["action_operation"] == "unblock" for incident_id in incident_ids)
        stale_unblock = db.create_incident(detection, "event-stale-ip-unblock")
        db.update_incident(stale_unblock["id"], action="PENDING|unblock|8.8.8.8|operator", actor="operator")
        newer_block = client.post(f"/api/incidents/{incident_ids[1]}/block", headers=headers)
        assert newer_block.status_code == 200
        assert db.get_incident(stale_unblock["id"])["action"].startswith("CANCELLED:")
    assert unblocks == ["8.8.8.8"]
    assert db.get_incident(incident_ids[1])["action_operation"] == "block"
    assert db.get_incident(incident_ids[0])["action_operation"] == "unblock"


def test_pipeline_shutdown_error_still_closes_database(tmp_path, monkeypatch):
    from threading import Event

    from app.pipeline import EventPipeline as PipelineClass

    app = create_app(config(tmp_path))
    db = app.state.database
    closed = Event()
    original_close = db.close

    def close_database():
        closed.set()
        original_close()

    def fail_pipeline_stop(self, _timeout=10.0):
        self.stop_event.set()
        raise RuntimeError("simulated drain timeout")

    monkeypatch.setattr(db, "close", close_database)
    monkeypatch.setattr(PipelineClass, "stop", fail_pipeline_stop)
    with TestClient(app):
        pass
    assert closed.is_set()


def test_shared_memory_database_survives_per_operation_connection_close():
    db = Database(":memory:")
    db.initialize()
    with db.connect() as conn:
        assert conn.execute("PRAGMA synchronous").fetchone()[0] == 2
    assert db.stats()["total"] == 0
    assert db.claim_event("edge-1", "memory-event")
    assert not db.claim_event("edge-1", "memory-event")
    db.close()


def test_schema_migration_adds_event_id_and_rejects_newer_versions(tmp_path):
    path = tmp_path / "legacy.sqlite3"
    legacy = sqlite3.connect(path)
    legacy.executescript("""CREATE TABLE incidents (
        id INTEGER PRIMARY KEY, rule_id TEXT NOT NULL, title TEXT NOT NULL,
        severity TEXT NOT NULL, source_ip TEXT, actor_mac TEXT, target TEXT NOT NULL,
        evidence TEXT NOT NULL, source_type TEXT NOT NULL, sensor_id TEXT NOT NULL,
        confidence REAL NOT NULL, response_eligible INTEGER NOT NULL,
        status TEXT NOT NULL, action TEXT NOT NULL, observed_at TEXT NOT NULL,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    ); PRAGMA user_version=1;""")
    legacy.close()
    db = Database(str(path))
    db.initialize()
    with db.connect() as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(incidents)")}
        assert {"event_id", "action_operation", "action_actor", "action_expires_at"} <= columns
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 6
        assert {row[1] for row in conn.execute("PRAGMA table_info(endpoint_devices)")} == {
            "sensor_id", "platform", "hostname", "os_version", "agent_version", "first_seen", "last_seen"
        }
        assert {row[1] for row in conn.execute("PRAGMA table_info(suppressions)")} == {
            "id", "rule_id", "match_field", "match_value", "reason", "created_by", "created_at", "expires_at"
        }
        assert {row[1] for row in conn.execute("PRAGMA table_info(asset_identity)")} == {
            "ip", "owner", "asset", "location", "updated_at", "updated_by"
        }

    newer = tmp_path / "newer.sqlite3"
    future = sqlite3.connect(newer)
    future.execute("PRAGMA user_version=7")
    future.close()
    with pytest.raises(RuntimeError, match="newer than this application supports"):
        Database(str(newer)).initialize()


def test_failed_schema_migration_rolls_back_all_ddl(tmp_path):
    path = tmp_path / "incompatible.sqlite3"
    legacy = sqlite3.connect(path)
    legacy.execute("CREATE TABLE incidents (id INTEGER PRIMARY KEY)")
    legacy.execute("PRAGMA user_version=1")
    legacy.close()

    with pytest.raises(RuntimeError, match="Incompatible incidents table"):
        Database(str(path)).initialize()

    with sqlite3.connect(path) as check:
        columns = {row[1] for row in check.execute("PRAGMA table_info(incidents)")}
        tables = {row[0] for row in check.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert columns == {"id"}
        assert "event_receipts" not in tables and "audit_log" not in tables
        assert check.execute("PRAGMA user_version").fetchone()[0] == 1


def test_event_pipeline_is_idempotent_and_drains_on_stop(tmp_path):
    db = Database(str(tmp_path / "pipeline.sqlite3"))
    db.initialize()
    seen = []
    pipeline = EventPipeline(db, DetectorEngine(Settings()), lambda detection, event_id: seen.append(detection), capacity=100)
    pipeline.start()
    value = event(event_type="security.alert", metadata={"rule_id": "UPSTREAM", "severity": "HIGH"})
    assert pipeline.submit(value)
    assert pipeline.submit(value)
    pipeline.stop()
    assert pipeline.health()["duplicate"] == 1
    assert len(seen) == 1


def test_local_sensor_ack_waits_for_durable_processed_receipt(tmp_path):
    db = Database(str(tmp_path / "local-receipt.sqlite3"))
    db.initialize()
    pipeline = EventPipeline(db, DetectorEngine(Settings()), lambda detection, event_id: None, capacity=100)
    pipeline.start()
    value = event(event_type="network.tcp.syn", src_ip="8.8.8.8", dst_ip="10.0.0.9", dst_port=443)
    assert pipeline.submit_and_wait(value, timeout=2)
    assert db.has_event(value.sensor_id, str(value.event_id))
    pipeline.stop()


def test_pipeline_retries_transient_detection_callback_failure(tmp_path):
    db = Database(str(tmp_path / "pipeline-retry.sqlite3"))
    db.initialize()
    calls = 0
    persisted = []

    def transient_failure(detection, _event_id):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("temporary persistence outage")
        persisted.append(detection)

    pipeline = EventPipeline(db, DetectorEngine(Settings()), transient_failure, capacity=100)
    pipeline.start()
    value = event(event_type="security.alert", metadata={"rule_id": "RETRY_TEST", "severity": "HIGH"})
    assert pipeline.submit(value)
    deadline = time.monotonic() + 3
    while not db.has_event(value.sensor_id, str(value.event_id)) and time.monotonic() < deadline:
        time.sleep(0.02)
    pipeline.stop()
    assert calls == 2 and len(persisted) == 1
    assert pipeline.health()["processing_retries"] == 1
    assert pipeline.health().get("failed", 0) == 0


def test_packet_processing_failure_marks_sensor_degraded(tmp_path):
    from app.sensors import PacketCaptureSensor

    db = Database(str(tmp_path / "processing-failure.sqlite3"))
    db.initialize()
    sensor_ref = {}

    def fail_detection(_detection, _event_id):
        raise RuntimeError("simulated persistence failure")

    def report_failure(_event, error):
        sensor_ref["sensor"].processing_failed(error)

    pipeline = EventPipeline(db, DetectorEngine(Settings()), fail_detection, capacity=100,
                             on_processing_failure=report_failure)
    sensor_ref["sensor"] = PacketCaptureSensor("edge-1", "eth0", "", pipeline.submit)
    pipeline.start()
    sensor_ref["sensor"]._emit(event_type="security.alert",
                                metadata={"rule_id": "TEST", "severity": "HIGH"})
    deadline = time.monotonic() + 2
    while not pipeline.health().get("failed") and time.monotonic() < deadline:
        time.sleep(0.01)
    health = sensor_ref["sensor"].health()
    assert health["events_accepted"] == 1 and health["events_failed"] == 1
    assert health["events_dropped"] == 0 and health["state"] == "degraded"
    assert pipeline.health()["failed_by_sensor"] == {"edge-1": 1}
    pipeline.stop()


def test_non_detection_event_receipt_survives_pipeline_restart(tmp_path):
    db = Database(str(tmp_path / "receipts.sqlite3"))
    db.initialize()
    value = event(event_type="network.tcp.syn", src_ip="8.8.8.8", dst_ip="10.0.0.9", dst_port=443)
    for pass_index in range(2):
        pipeline = EventPipeline(db, DetectorEngine(Settings()), lambda detection, event_id: None, capacity=100)
        pipeline.start()
        assert pipeline.submit(value)
        pipeline.stop()
        if pass_index == 1:
            assert pipeline.health()["duplicate"] == 1
    assert db.has_event(value.sensor_id, str(value.event_id))


def test_production_requires_operator_and_sensor_tokens(tmp_path):
    settings = config(tmp_path, production=True, operator_token="short", sensor_tokens={})
    with pytest.raises(ValueError):
        settings.validate()


@pytest.mark.parametrize("minutes", [0, 1441])
def test_firewall_block_duration_is_bounded(minutes):
    with pytest.raises(ValueError, match="CW_BLOCK_MINUTES"):
        Settings(operator_token=OPERATOR, block_minutes=minutes).validate()
    Settings(operator_token=OPERATOR, block_minutes=1440).validate()


def test_sensor_credentials_are_nonempty_distinct_and_operator_separate():
    with pytest.raises(ValueError, match="sensor token"):
        Settings(operator_token=OPERATOR, sensor_tokens={"edge": ""}).validate()
    with pytest.raises(ValueError, match="unique"):
        Settings(operator_token=OPERATOR, sensor_tokens={"a": SENSOR, "b": SENSOR}).validate()
    with pytest.raises(ValueError, match="different"):
        Settings(operator_token=OPERATOR, sensor_tokens={"edge": OPERATOR}).validate()


def test_local_sensor_ids_are_validated_and_platform_paths_are_canonical(tmp_path):
    with pytest.raises(ValueError, match="CW_NODE_ID"):
        config(tmp_path, node_id="bad/node", ssh_log_path="/var/log/auth.log").validate()
    sensor_id = packet_sensor_id("edge-node", r"\\Device\\NPF_{a1b2-c3d4}")
    assert len(sensor_id) <= 96
    assert all(char.isalnum() or char in "_.:-" for char in sensor_id)
    cfg = config(tmp_path, node_id="edge-node", packet_capture_enabled=True,
                 packet_interfaces=(r"\\Device\\NPF_{a1b2-c3d4}",))
    cfg.validate()
    assert sensor_id in cfg.local_sensor_ids


def test_chunked_request_without_content_length_is_limited(tmp_path):
    app = create_app(config(tmp_path, max_request_bytes=4096))
    with TestClient(app) as client:
        response = client.post("/api/auth/verify", content=iter([b"a" * 3000, b"b" * 2000]),
                               headers={"Content-Type": "text/plain"})
        assert response.status_code == 413


def test_incident_reads_and_websocket_are_protected(tmp_path):
    app = create_app(config(tmp_path))
    with TestClient(app) as client:
        assert client.get("/api/incidents").status_code == 401
        assert client.get("/api/stats").status_code == 401
        with pytest.raises(WebSocketDisconnect), client.websocket_connect("/ws?ticket=not-valid"):
            pass
        assert client.get("/healthz").json() == {"status": "ok"}


def test_sensor_event_ingest_requires_credential_matches_sensor_and_is_async(tmp_path):
    app = create_app(config(tmp_path, sensor_source_types={"edge-1": ("ndr",)}))
    with TestClient(app) as client:
        body = {"events": [{"sensor_id": "edge-1", "source_type": "ndr", "event_type": "security.alert",
                            "metadata": {"rule_id": "NDR_TEST", "severity": "HIGH"}}]}
        assert client.post("/api/v1/events", json=body).status_code == 401
        headers = {"X-Sensor-ID": "edge-1", "Authorization": f"Bearer {SENSOR}"}
        bad = {"events": [{**body["events"][0], "sensor_id": "edge-2"}]}
        assert client.post("/api/v1/events", json=bad, headers=headers).status_code == 403
        response = client.post("/api/v1/events", json=body, headers=headers)
        assert response.status_code == 202
        assert response.json()["accepted"] == 1
        receipt_url = f"/api/v1/events/{response.json()['accepted_event_ids'][0]}/receipt"
        deadline = time.monotonic() + 2
        while True:
            receipt = client.get(receipt_url, headers=headers).json()
            if receipt["status"] == "processed":
                break
            if time.monotonic() >= deadline:
                pytest.fail(f"event receipt did not reach processed: {receipt}")
            time.sleep(.05)
        receipt_batch = client.post("/api/v1/events/receipts",
                                    json={"event_ids": response.json()["accepted_event_ids"]}, headers=headers)
        assert receipt_batch.status_code == 200
        assert set(receipt_batch.json()["statuses"].values()) == {"processed"}
        other_sensor_headers = {"X-Sensor-ID": "edge-other", "Authorization": f"Bearer {SENSOR}"}
        assert client.get(receipt_url, headers=other_sensor_headers).status_code == 401
        assert client.post("/api/v1/events/receipts",
                           json={"event_ids": response.json()["accepted_event_ids"]},
                           headers=other_sensor_headers).status_code == 401
        operator_headers = {"Authorization": f"Bearer {OPERATOR}"}
        assert client.get("/api/incidents", headers=operator_headers).json()[0]["rule_id"] == "NDR_TEST"


def test_windows_endpoint_heartbeat_requires_explicit_sensor_policy_and_operator_read(tmp_path):
    payload = {"platform": "windows", "hostname": "WS-17", "os_version": "Windows 11 build 26100",
               "agent_version": "0.1.0"}
    headers = {"X-Sensor-ID": "edge-1", "Authorization": f"Bearer {SENSOR}"}
    operator_headers = {"Authorization": f"Bearer {OPERATOR}"}

    (tmp_path / "unprovisioned").mkdir()
    (tmp_path / "managed").mkdir()
    unprovisioned = create_app(config(tmp_path / "unprovisioned"))
    with TestClient(unprovisioned) as client:
        assert client.post("/api/v1/heartbeat", json=payload).status_code == 401
        assert client.post("/api/v1/heartbeat", json=payload, headers=headers).status_code == 403

    cfg = config(tmp_path / "managed", sensor_source_types={"edge-1": ("endpoint-agent",)})
    app = create_app(cfg)
    with TestClient(app) as client:
        assert client.get("/api/devices").status_code == 401
        assert client.get("/api/devices", headers=headers).status_code == 401
        missing = client.get("/api/health", headers=operator_headers).json()
        assert missing["status"] == "degraded"
        assert missing["source_summary"]["endpoint_devices_online"] == 0
        assert client.post("/api/v1/heartbeat", json={**payload, "platform": "linux"}, headers=headers).status_code == 422
        assert client.post("/api/v1/heartbeat", json={**payload, "extra": "rejected"}, headers=headers).status_code == 422
        response = client.post("/api/v1/heartbeat", json=payload, headers=headers)
        assert response.status_code == 200 and response.json()["status"] == "acknowledged"
        assert client.get("/api/health", headers=operator_headers).json()["status"] == "ok"
        devices = client.get("/api/devices", headers=operator_headers).json()["devices"]
        assert len(devices) == 1
        assert devices[0]["sensor_id"] == "edge-1" and devices[0]["hostname"] == "WS-17"
        assert devices[0]["platform"] == "windows" and devices[0]["status"] == "online"

        changed = client.post("/api/v1/heartbeat", json={**payload, "agent_version": "0.1.1"}, headers=headers)
        assert changed.status_code == 200
        stored = Database(cfg.database).list_endpoint_devices()[0]
        assert stored["agent_version"] == "0.1.1"
        with Database(cfg.database).connect() as db:
            stale = (datetime.now(timezone.utc) - timedelta(minutes=4)).isoformat()
            db.execute("UPDATE endpoint_devices SET last_seen=? WHERE sensor_id=?", (stale, "edge-1"))
        app.state.database._endpoint_health_expires = 0.0
        offline = client.get("/api/devices", headers=operator_headers).json()["devices"]
        assert offline[0]["status"] == "offline"
        assert client.get("/api/health", headers=operator_headers).json()["status"] == "degraded"
        assert client.get("/api/devices", params={"cursor": "not-a-cursor"},
                          headers=operator_headers).status_code == 400
        Database(cfg.database).upsert_endpoint_device("edge-2", "windows", "WS-18", "Windows 11", "0.1.0")
        page_one = client.get("/api/devices", params={"limit": 1}, headers=operator_headers).json()
        assert len(page_one["devices"]) == 1 and page_one["has_more"] is True
        page_two = client.get("/api/devices", params={"limit": 1, "cursor": page_one["next_cursor"]},
                              headers=operator_headers).json()
        assert len(page_two["devices"]) == 1 and page_two["has_more"] is False
        assert {page_one["devices"][0]["sensor_id"], page_two["devices"][0]["sensor_id"]} == {"edge-1", "edge-2"}


def test_ingest_binds_source_type_to_sensor_identity(tmp_path):
    app = create_app(config(tmp_path, sensor_source_types={"edge-1": ("identity",)},
                           trusted_response_sensor_ids=("edge-1",)))
    body = {"events": [{"sensor_id": "edge-1", "source_type": "network",
                        "event_type": "endpoint.auth.failure", "src_ip": "8.8.8.8"}]}
    headers = {"X-Sensor-ID": "edge-1", "Authorization": f"Bearer {SENSOR}"}
    with TestClient(app) as client:
        assert client.post("/api/v1/events", json=body, headers=headers).status_code == 403
        body["events"][0]["source_type"] = "identity"
        assert client.post("/api/v1/events", json=body, headers=headers).status_code == 202


def test_auto_block_requires_identity_bound_trusted_sensor(tmp_path):
    cfg = config(tmp_path, auto_block=True, firewall_enabled=True, firewall_dry_run=False,
                 allowlist_cidrs=("10.0.0.0/8",), trusted_response_sensor_ids=("edge-1",))
    with pytest.raises(ValueError, match="identity source type"):
        cfg.validate()
    cfg = config(tmp_path, auto_block=True, firewall_enabled=True, firewall_dry_run=False,
                 allowlist_cidrs=("10.0.0.0/8",), trusted_response_sensor_ids=("edge-1",),
                 sensor_source_types={"edge-1": ("identity",)})
    cfg.validate()
    cfg = config(tmp_path, auto_block=True, firewall_enabled=True, firewall_dry_run=False,
                 allowlist_cidrs=("10.0.0.0/8",), trusted_response_sensor_ids=("edge-1",),
                 sensor_tokens={"edge-1": SENSOR, "edge-2": "another-sensor-token-is-also-at-least-32-chars"},
                 sensor_source_types={"edge-1": ("identity",)})
    with pytest.raises(ValueError, match="remote sensor"):
        cfg.validate()


def test_every_remote_sensor_requires_source_policy_even_without_auto_block():
    cfg = Settings(operator_token=OPERATOR, sensor_tokens={"edge-1": SENSOR}, sensor_source_types={})
    with pytest.raises(ValueError, match="explicit source-type mapping"):
        cfg.validate()


def test_builtin_ssh_sensor_can_be_explicitly_trusted_without_remote_token(tmp_path):
    cfg = config(tmp_path, node_id="server-a", ssh_log_path="/var/log/auth.log",
                 auto_block=True, firewall_enabled=True, firewall_dry_run=False,
                 allowlist_cidrs=("10.0.0.0/8",),
                 trusted_response_sensor_ids=("server-a:ssh-auth-log",),
                 sensor_source_types={"edge-1": ("network",),
                                      "server-a:ssh-auth-log": ("identity",)})
    assert "server-a:ssh-auth-log" not in cfg.sensor_tokens
    cfg.validate()


def test_authenticated_session_gets_one_time_websocket_ticket(tmp_path):
    app = create_app(config(tmp_path))
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {OPERATOR}"}
        ticket = client.post("/api/ws-ticket", headers=headers).json()["ticket"]
        with client.websocket_connect(f"/ws?ticket={ticket}") as ws:
            assert ws.receive_json()["type"] == "connected"
        with pytest.raises(WebSocketDisconnect), client.websocket_connect(f"/ws?ticket={ticket}"):
            pass


def test_production_mode_does_not_expose_synthetic_routes(tmp_path):
    app = create_app(config(tmp_path, production=True, operator_token=OPERATOR * 2,
                            sensor_tokens={"edge-1": SENSOR * 2}))
    with TestClient(app) as client:
        assert client.post("/api/simulate/port-scan").status_code == 404


def test_dashboard_contains_no_demo_simulation_or_interpolated_html_fields():
    from pathlib import Path
    root = Path(__file__).parents[1] / "app" / "web"
    js = (root / "app.js").read_text(encoding="utf-8")
    html = (root / "index.html").read_text(encoding="utf-8")
    assert "/api/simulate" not in js and "simulate" not in js.lower()
    assert "innerHTML" not in js
    assert "textContent" in js
    assert "token" not in html.lower() or "operator token" in html.lower()


def test_incident_keyset_pagination_is_bounded_and_export_discloses_truncation(tmp_path):
    cfg = config(tmp_path)
    app = create_app(cfg)
    headers = {"Authorization": f"Bearer {OPERATOR}"}
    with TestClient(app) as client:
        db = app.state.database
        for index in range(501):
            db.create_incident(Detection(
                rule_id="CURSOR_TEST", title="Pagination test record", severity="LOW",
                source_ip=None, target="test", evidence="test fixture",
                observed_at=datetime.now(timezone.utc), source_type="network", sensor_id="edge-1"),
                event_id=f"cursor-event-{index}")
        db.update_incident(1, status="CLOSED")

        first = client.get("/api/incidents", params={"limit": 2, "status": "OPEN"}, headers=headers)
        assert first.status_code == 200 and len(first.json()) == 2
        assert first.headers["x-total-count"] == "500"
        assert first.headers["x-has-more"] == "true"
        cursor = first.headers["x-next-cursor"]
        assert cursor

        second = client.get("/api/incidents", params={"limit": 2, "status": "OPEN", "cursor": cursor}, headers=headers)
        assert second.status_code == 200 and len(second.json()) == 2
        assert second.headers["x-total-count"] == "500"
        assert int(first.json()[-1]["id"]) > int(second.json()[0]["id"])

        assert client.get("/api/incidents", params={"offset": 10001}, headers=headers).status_code == 422
        assert client.get("/api/incidents", params={"offset": 1, "cursor": cursor}, headers=headers).status_code == 400
        assert client.get("/api/incidents", params={"cursor": "not!valid"}, headers=headers).status_code == 400
        assert client.get("/api/incidents", params={"cursor": "KzE"}, headers=headers).status_code == 400
        assert client.get("/api/incidents", params={"cursor": "MV8w"}, headers=headers).status_code == 400

        exported = client.get("/api/incidents/export", headers=headers).json()
        assert exported["count"] == 500 and exported["total"] == 501
        assert exported["truncated"] is True and "cursor-paginated" in exported["warning"]
