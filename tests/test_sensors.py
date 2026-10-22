from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from uuid import uuid4

from app.events import TelemetryEvent
from app.sensors import PacketCaptureSensor, SSHAuthLogSensor


def make_event():
    return TelemetryEvent(sensor_id="sensor-1", source_type="identity",
                          event_type="endpoint.auth.failure", src_ip="8.8.8.8",
                          observed_at=datetime.now(timezone.utc), event_id=uuid4())


def test_packet_capture_reports_local_queue_drops():
    sensor = PacketCaptureSensor("sensor-1", "eth0", "", lambda _event: False)
    sensor._emit(event_type="network.tcp.syn", src_ip="8.8.8.8", dst_ip="10.0.0.1", dst_port=22)
    health = sensor.health()
    assert health["state"] == "degraded"
    assert health["events_dropped"] == 1
    assert "queue full" in health["detail"].lower()


def test_packet_capture_reports_event_normalization_failures():
    sensor = PacketCaptureSensor("invalid/id", "eth0", "", lambda _event: True)
    sensor._emit(event_type="network.tcp.syn", src_ip="not-an-ip", dst_ip="10.0.0.1", dst_port=22)
    health = sensor.health()
    assert health["state"] == "degraded"
    assert health["events_dropped"] == 1
    assert "normalization" in health["last_error"].lower()


def test_ssh_auth_event_retries_until_queue_accepts():
    results = iter((False, False, True))
    sensor = SSHAuthLogSensor("sensor-1", "/tmp/auth.log", lambda _event: next(results))
    assert sensor._submit_with_backpressure(make_event()) is True
    health = sensor.health()
    assert health["events_accepted"] == 1
    assert health["backpressure_retries"] == 2
    assert health["events_dropped"] == 0
    assert health["state"] == "degraded"


def test_ssh_event_loss_on_forced_shutdown_is_explicit():
    sensor = SSHAuthLogSensor("sensor-1", "/tmp/auth.log", lambda _event: False)
    sensor.stop_event.set()
    sensor._shutdown_deadline = time.monotonic() - 1
    assert sensor._submit_with_backpressure(make_event()) is False
    health = sensor.health()
    assert health["state"] == "failed"
    assert health["events_dropped"] == 1


def test_ssh_log_cursor_retries_and_resumes_after_restart(tmp_path):
    log = tmp_path / "auth.log"
    cursor = tmp_path / "ssh.cursor"
    log.write_text("", encoding="utf-8")
    calls = 0
    accepted = []

    def submit(event):
        nonlocal calls
        calls += 1
        if calls == 1:
            return False
        accepted.append(event)
        return True

    sensor = SSHAuthLogSensor("sensor-1", str(log), submit, str(cursor))
    sensor.start()
    deadline = time.monotonic() + 3
    while sensor.health()["state"] != "running" and time.monotonic() < deadline:
        time.sleep(0.02)
    line = "Oct  4 12:00:00 host sshd[123]: Failed password for root from 198.51.100.8 port 2222 ssh2\n"
    with log.open("a", encoding="utf-8") as handle:
        handle.write(line)
    deadline = time.monotonic() + 3
    while not accepted and time.monotonic() < deadline:
        time.sleep(0.02)
    assert len(accepted) == 1
    assert sensor.health()["backpressure_retries"] == 1

    inode_before = log.stat().st_ino
    replacement = "Oct  4 12:01:00 host sshd[123]: Failed publickey for root from 203.0.113.4 port 22 ssh2\n"
    assert len(replacement) < len(line)
    log.write_text(replacement, encoding="utf-8")  # copy-truncate preserves the inode
    assert log.stat().st_ino == inode_before
    deadline = time.monotonic() + 3
    while len(accepted) < 2 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert len(accepted) == 2
    assert accepted[1].src_ip == "203.0.113.4"
    assert accepted[0].event_id != accepted[1].event_id
    assert sensor.health()["cursor_resets"] == 1
    sensor.stop()
    saved = json.loads(cursor.read_text(encoding="utf-8"))
    assert saved["offset"] == log.stat().st_size and saved["generation"] == 1

    replayed = []
    resumed = SSHAuthLogSensor("sensor-1", str(log), lambda event: replayed.append(event) or True, str(cursor))
    resumed.start()
    time.sleep(0.25)
    resumed.stop()
    assert replayed == []
