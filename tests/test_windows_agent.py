from __future__ import annotations

import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import BytesIO
from pathlib import Path

import pytest

AGENT_PATH = Path(__file__).parents[1] / "windows-agent" / "campuswatch_agent.py"
sys.path.insert(0, str(AGENT_PATH.parent))
import campuswatch_agent as agent  # noqa: E402

TOKEN = "independent-per-device-token-with-32-plus-characters"


@pytest.fixture(autouse=True)
def reset_windows_query_gate(monkeypatch):
    monkeypatch.setattr(agent, "_WINDOWS_QUERY_GATE", threading.Lock())


def config(tmp_path, **overrides):
    values = {
        "api_base_url": "https://campuswatch.example.org",
        "sensor_id": "win-device-17",
        "sensor_token": TOKEN,
        "state_path": str(tmp_path / "agent.sqlite3"),
    }
    values.update(overrides)
    return agent.AgentConfig.from_mapping(values)


def security_event(record_id=43, *, channel="Security", event_id=4625, fields=None):
    data = fields or {"TargetUserName": "Administrator", "IpAddress": "10.20.1.44",
                     "LogonType": "10", "Status": "0xC000006D"}
    return {
        "event_id": event_id,
        "record_id": record_id,
        "observed_at": "2026-10-04T13:00:00.000Z",
        "channel": channel,
        "computer": "WS-17.corp.example",
        "provider": "Microsoft-Windows-Security-Auditing",
        "data": data,
    }


def test_agent_config_requires_tls_and_never_reveals_sensor_token(tmp_path):
    cfg = config(tmp_path)
    assert cfg.api_base_url == "https://campuswatch.example.org"
    assert TOKEN not in repr(cfg)
    with pytest.raises(agent.AgentConfigError, match="HTTPS"):
        config(tmp_path, api_base_url="http://api.example.org")
    assert config(tmp_path, api_base_url="http://127.0.0.1:8000").api_base_url == "http://127.0.0.1:8000"
    with pytest.raises(agent.AgentConfigError, match="32 characters"):
        config(tmp_path, sensor_token="too-short")
    with pytest.raises(agent.AgentConfigError, match="batch_size"):
        config(tmp_path, batch_size=101)
    with pytest.raises(agent.AgentConfigError, match="state_path"):
        config(tmp_path, state_path=42)


def test_parse_and_normalize_security_event_without_unsafe_actor_attribution():
    xml = '''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4625</EventID>
      <TimeCreated SystemTime="2026-10-04T13:00:00.000Z"/><EventRecordID>43</EventRecordID>
      <Channel>Security</Channel><Computer>WS-17.corp.example</Computer></System>
      <EventData><Data Name="TargetUserName">Administrator</Data><Data Name="IpAddress">127.0.0.1</Data>
      <Data Name="LogonType">10</Data></EventData></Event>'''
    parsed = agent.parse_event_xml(xml)
    assert len(parsed) == 1 and parsed[0]["record_id"] == 43
    event = agent.normalize_windows_event(parsed[0], "win-device-17", generation=2)
    assert event["event_type"] == "endpoint.auth.failure"
    assert event["src_ip"] is None  # loopback is not represented as an external actor
    assert event["metadata"]["target_user"] == "Administrator"
    assert agent.normalize_windows_event(parsed[0], "win-device-17", generation=2)["event_id"] == event["event_id"]
    assert agent.normalize_windows_event(parsed[0], "win-device-17", generation=3)["event_id"] != event["event_id"]


def test_multiple_event_xml_fragments_and_defender_mapping():
    one = '''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
    <Provider Name="Microsoft-Windows-Windows Defender"/><EventID>1116</EventID>
    <TimeCreated SystemTime="2026-10-04T13:00:00Z"/><EventRecordID>5</EventRecordID>
    <Channel>Microsoft-Windows-Windows Defender/Operational</Channel><Computer>WS-17</Computer></System>
    <EventData><Data Name="Threat Name">Trojan:Win32/Test</Data><Data Name="Severity Name">Severe</Data></EventData></Event>'''
    two = one.replace("<EventID>1116</EventID>", "<EventID>1121</EventID>").replace(
        "<EventRecordID>5</EventRecordID>", "<EventRecordID>6</EventRecordID>")
    events = agent.parse_event_xml(one + two)
    assert [row["record_id"] for row in events] == [5, 6]
    normalized = agent.normalize_windows_event(events[0], "win-device-17")
    assert normalized["event_type"] == "security.alert"
    assert normalized["metadata"]["rule_id"] == "WINDOWS_DEFENDER_1116"
    assert normalized["metadata"]["severity"] == "CRITICAL"
    assert "Trojan:Win32/Test" in normalized["metadata"]["summary"]


def test_outbox_and_cursor_commit_together_and_capacity_rolls_back(tmp_path):
    state = agent.DurableAgentState(tmp_path / "agent.sqlite3", max_events=1)
    state.initialize_cursor(agent.SECURITY_CHANNEL, 42)
    first = agent.normalize_windows_event(security_event(43), "win-device-17")
    state.persist_capture(agent.SECURITY_CHANNEL, 0, 43, [first])
    assert state.cursor(agent.SECURITY_CHANNEL) == (0, 43)
    assert state.count() == 1

    second = agent.normalize_windows_event(security_event(44), "win-device-17")
    with pytest.raises(agent.OutboxFullError):
        state.persist_capture(agent.SECURITY_CHANNEL, 0, 44, [second])
    assert state.cursor(agent.SECURITY_CHANNEL) == (0, 43)
    assert state.count() == 1


def test_delivery_keeps_events_until_processed_receipt(tmp_path):
    state = agent.DurableAgentState(tmp_path / "agent.sqlite3")
    payload = agent.normalize_windows_event(security_event(), "win-device-17")
    state.initialize_cursor(agent.SECURITY_CHANNEL, 42)
    state.persist_capture(agent.SECURITY_CHANNEL, 0, 43, [payload])

    class FakeAPI:
        def __init__(self):
            self.receipt_status = "pending"
            self.sent = []

        def receipts(self, event_ids):
            return {"statuses": {event_id: self.receipt_status for event_id in event_ids}}

        def ingest(self, events):
            self.sent.extend(events)
            return {"accepted_event_ids": [event["event_id"] for event in events]}

    api = FakeAPI()
    agent.delivery_cycle(state, api, batch_size=10, resend_after_seconds=3600)
    assert state.count() == 1 and len(api.sent) == 1
    api.receipt_status = "processed"
    agent.delivery_cycle(state, api, batch_size=10, resend_after_seconds=3600)
    assert state.count() == 0


def test_wevtutil_query_is_fixed_no_shell_and_record_cursor_bound(monkeypatch):
    xml = '''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
    <Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4625</EventID>
    <TimeCreated SystemTime="2026-10-04T13:00:00Z"/><EventRecordID>43</EventRecordID>
    <Channel>Security</Channel><Computer>WS-17</Computer></System><EventData/></Event>'''
    observed = {}

    class FakeProcess:
        def __init__(self, command, **kwargs):
            observed["command"] = command
            observed.update(kwargs)
            self.stdout = BytesIO(xml.encode())
            self.killed = False

        def wait(self, timeout=None):
            observed["wait_timeout"] = timeout
            return 0

        def kill(self):
            self.killed = True

    def fake_popen(command, **kwargs):
        return FakeProcess(command, **kwargs)

    monkeypatch.setattr(agent.subprocess, "Popen", fake_popen)
    events = agent.WindowsEventSource().read_after("Security", 42, 10)
    assert len(events) == 1 and events[0]["record_id"] == 43
    assert observed["command"][0] == "wevtutil.exe"
    assert "EventRecordID > 42" in " ".join(observed["command"])
    assert observed["shell"] is False
    assert observed["stderr"] == agent.subprocess.DEVNULL
    assert observed["wait_timeout"] <= 20


def test_agent_api_rejects_redirect_without_forwarding_sensor_credentials(tmp_path):
    received = []
    destination = None

    class RedirectHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{destination.server_port}/collect")
            self.end_headers()

        def log_message(self, *_args):
            pass

    class CaptureHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_args):
            pass

    destination = HTTPServer(("127.0.0.1", 0), CaptureHandler)
    origin = HTTPServer(("127.0.0.1", 0), RedirectHandler)
    threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (destination, origin)]
    for thread in threads:
        thread.start()
    try:
        api = agent.AgentAPI(config(tmp_path, api_base_url=f"http://127.0.0.1:{origin.server_port}"))
        with pytest.raises(agent.AgentHTTPError) as error:
            api._request("POST", "/api/v1/events", {"events": []})
        assert error.value.status == 302
        assert received == []
    finally:
        for server in (origin, destination):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=1)


def test_wevtutil_baseexception_reader_failure_fails_query_instead_of_partial_xml(monkeypatch):
    process = None

    class FailingStream:
        closed = False

        def read(self, _size=-1):
            raise KeyboardInterrupt("simulated stream interruption")

        def close(self):
            self.closed = True

    class FakeProcess:
        def __init__(self, _command, **_kwargs):
            nonlocal process
            process = self
            self.stdout = FailingStream()

        def wait(self, timeout=None):
            return 0

        def kill(self):
            pass

    monkeypatch.setattr(agent.subprocess, "Popen", FakeProcess)
    source = agent.WindowsEventSource(timeout_seconds=1)
    with pytest.raises(RuntimeError, match="Could not read bounded Windows Event Log output"):
        source._query("Security", None, 1, False)
    assert process is not None and process.stdout.closed
    assert not agent._WINDOWS_QUERY_GATE.locked()


def test_wevtutil_output_limit_kills_child_while_streaming(monkeypatch):
    process = None

    class FakeProcess:
        def __init__(self, _command, **_kwargs):
            nonlocal process
            process = self
            self.stdout = BytesIO(b"x" * (agent.MAX_EVENT_XML_BYTES + 1024))
            self.killed = False

        def wait(self, timeout=None):
            return -9 if self.killed else 0

        def kill(self):
            self.killed = True

    monkeypatch.setattr(agent.subprocess, "Popen", FakeProcess)
    with pytest.raises(RuntimeError, match="exceeded the configured 4 MiB"):
        agent.WindowsEventSource()._query("Security", None, 1, False)
    assert process is not None and process.killed


def test_state_outbox_is_reopened_and_cursor_survives_restart(tmp_path):
    path = tmp_path / "agent.sqlite3"
    event = agent.normalize_windows_event(security_event(), "win-device-17")
    first = agent.DurableAgentState(path)
    first.initialize_cursor(agent.SECURITY_CHANNEL, 42)
    first.persist_capture(agent.SECURITY_CHANNEL, 0, 43, [event])
    second = agent.DurableAgentState(path)
    assert second.cursor(agent.SECURITY_CHANNEL) == (0, 43)
    assert second.pending()[0]["event_id"] == event["event_id"]


def test_wevtutil_timeout_uses_bounded_post_kill_wait(monkeypatch):
    waits = []
    process = None

    class FakeProcess:
        def __init__(self, _command, **_kwargs):
            nonlocal process
            process = self
            self.stdout = BytesIO(b"")
            self.killed = False

        def wait(self, timeout=None):
            waits.append(timeout)
            raise agent.subprocess.TimeoutExpired("wevtutil.exe", timeout)

        def kill(self):
            self.killed = True

    monkeypatch.setattr(agent.subprocess, "Popen", FakeProcess)
    with pytest.raises(RuntimeError, match="wevtutil timed out"):
        agent.WindowsEventSource(timeout_seconds=0.01)._query("Security", None, 1, False)
    assert process is not None and process.killed
    assert waits == [0.01, 5]


def test_wevtutil_normal_exit_does_not_close_stalled_reader_synchronously(monkeypatch):
    monkeypatch.setattr(agent, "READER_JOIN_SECONDS", 0.01)
    process = None

    class StalledStream:
        closed = False

        def read(self, _size=-1):
            threading.Event().wait(timeout=0.05)
            return b""

        def close(self):
            self.closed = True

    class FakeProcess:
        def __init__(self, _command, **_kwargs):
            nonlocal process
            process = self
            self.stdout = StalledStream()
            self.killed = False
            self.waits = []

        def wait(self, timeout=None):
            self.waits.append(timeout)
            return 0

        def kill(self):
            self.killed = True

    monkeypatch.setattr(agent.subprocess, "Popen", FakeProcess)
    with pytest.raises(RuntimeError, match="reader did not stop after child exit"):
        agent.WindowsEventSource(timeout_seconds=1)._query("Security", None, 1, False)
    assert process is not None and process.killed and not process.stdout.closed
    assert process.waits == [1, agent.POST_KILL_WAIT_SECONDS]


def test_wevtutil_wait_error_runs_child_cleanup(monkeypatch):
    process = None

    class FakeProcess:
        def __init__(self, _command, **_kwargs):
            nonlocal process
            process = self
            self.stdout = BytesIO(b"")
            self.wait_calls = 0
            self.killed = False

        def wait(self, timeout=None):
            self.wait_calls += 1
            if self.wait_calls == 1:
                raise OSError("simulated wait failure")
            return -9

        def kill(self):
            self.killed = True

    monkeypatch.setattr(agent.subprocess, "Popen", FakeProcess)
    with pytest.raises(OSError, match="simulated wait failure"):
        agent.WindowsEventSource(timeout_seconds=1)._query("Security", None, 1, False)
    assert process is not None and process.killed and process.stdout.closed
    assert process.wait_calls == 2


def test_wevtutil_stuck_reader_quarantines_source_without_spawning_more(monkeypatch):
    monkeypatch.setattr(agent, "READER_JOIN_SECONDS", 0.01)
    release_after = threading.Event()
    launches = []

    class StalledStream:
        def read(self, _size=-1):
            release_after.wait(timeout=0.2)
            return b""

        def close(self):
            # Simulate a Windows pipe read that is not released by closing its parent handle.
            pass

    class FakeProcess:
        def __init__(self, _command, **_kwargs):
            launches.append(self)
            self.stdout = StalledStream()

        def wait(self, timeout=None):
            return 0

        def kill(self):
            pass

    monkeypatch.setattr(agent.subprocess, "Popen", FakeProcess)
    source = agent.WindowsEventSource(timeout_seconds=1)
    with pytest.raises(RuntimeError, match="reader did not stop after child exit"):
        source._query("Security", None, 1, False)
    assert source._reader_unhealthy is True
    with pytest.raises(RuntimeError, match="already active or quarantined"):
        agent.WindowsEventSource(timeout_seconds=1)._query("Security", None, 1, False)
    with pytest.raises(RuntimeError, match="source disabled after a stalled reader"):
        source._query("Security", None, 1, False)
    assert len(launches) == 1


def test_interrupted_cleanup_join_keeps_process_gate_quarantined(monkeypatch):
    monkeypatch.setattr(agent, "READER_JOIN_SECONDS", 0.01)
    original_thread = threading.Thread

    class InterruptingThread(original_thread):
        def join(self, timeout=None):
            if self.name == "campuswatch-wevtutil-reader":
                raise KeyboardInterrupt()
            return super().join(timeout)

    monkeypatch.setattr(agent.threading, "Thread", InterruptingThread)
    process = None

    class StalledStream:
        closed = False

        def read(self, _size=-1):
            threading.Event().wait(timeout=0.2)
            return b""

        def close(self):
            self.closed = True

    class FakeProcess:
        def __init__(self, _command, **_kwargs):
            nonlocal process
            process = self
            self.stdout = StalledStream()
            self.killed = False
            self.wait_calls = 0

        def wait(self, timeout=None):
            self.wait_calls += 1
            return 0

        def kill(self):
            self.killed = True

    monkeypatch.setattr(agent.subprocess, "Popen", FakeProcess)
    source = agent.WindowsEventSource(timeout_seconds=1)
    with pytest.raises(KeyboardInterrupt):
        source._query("Security", None, 1, False)
    assert source._reader_unhealthy and process is not None and process.killed
    assert not process.stdout.closed and process.wait_calls == 2
    with pytest.raises(RuntimeError, match="already active or quarantined"):
        agent.WindowsEventSource()._query("Security", None, 1, False)


def test_kill_worker_timeout_quarantines_query_gate(monkeypatch):
    monkeypatch.setattr(agent, "POST_KILL_WAIT_SECONDS", 0.01)
    monkeypatch.setattr(agent, "READER_JOIN_SECONDS", 0.01)
    launches = []
    release_kill = threading.Event()

    class FakeProcess:
        def __init__(self, _command, **_kwargs):
            launches.append(self)
            self.stdout = BytesIO(b"")
            self.wait_calls = 0
            self.killed = False

        def wait(self, timeout=None):
            self.wait_calls += 1
            if self.wait_calls == 1:
                raise agent.subprocess.TimeoutExpired("wevtutil.exe", timeout)
            raise agent.subprocess.TimeoutExpired("wevtutil.exe", timeout)

        def kill(self):
            self.killed = True
            release_kill.wait(timeout=0.2)

    monkeypatch.setattr(agent.subprocess, "Popen", FakeProcess)
    source = agent.WindowsEventSource(timeout_seconds=0.01)
    with pytest.raises(RuntimeError, match="wevtutil timed out"):
        source._query("Security", None, 1, False)
    assert source._reader_unhealthy and launches[0].killed
    with pytest.raises(RuntimeError, match="already active or quarantined"):
        agent.WindowsEventSource()._query("Security", None, 1, False)
    release_kill.set()


def test_reader_thread_start_failure_reaps_child_and_closes_pipe(monkeypatch):
    original_thread = threading.Thread

    class ReaderStartFailureThread(original_thread):
        def start(self):
            if self.name == "campuswatch-wevtutil-reader":
                raise RuntimeError("simulated reader start failure")
            return super().start()

    monkeypatch.setattr(agent.threading, "Thread", ReaderStartFailureThread)
    process = None

    class FakeProcess:
        def __init__(self, _command, **_kwargs):
            nonlocal process
            process = self
            self.stdout = BytesIO(b"")
            self.wait_calls = 0
            self.killed = False

        def wait(self, timeout=None):
            self.wait_calls += 1
            return 0

        def kill(self):
            self.killed = True

    monkeypatch.setattr(agent.subprocess, "Popen", FakeProcess)
    with pytest.raises(RuntimeError, match="simulated reader start failure"):
        agent.WindowsEventSource(timeout_seconds=1)._query("Security", None, 1, False)
    assert process is not None and process.killed and process.stdout.closed
    assert process.wait_calls == 1


def test_event_setup_failure_occurs_before_popen_and_releases_gate(monkeypatch):
    original_event = threading.Event
    popen_calls = []

    def fail_event_once(*_args, **_kwargs):
        raise MemoryError("simulated event allocation failure")

    monkeypatch.setattr(agent.threading, "Event", fail_event_once)
    monkeypatch.setattr(agent.subprocess, "Popen", lambda *args, **kwargs: popen_calls.append(args))
    with pytest.raises(MemoryError, match="event allocation failure"):
        agent.WindowsEventSource()._query("Security", None, 1, False)
    assert popen_calls == [] and not agent._WINDOWS_QUERY_GATE.locked()
    monkeypatch.setattr(agent.threading, "Event", original_event)


def test_reader_thread_constructor_failure_occurs_before_popen(monkeypatch):
    original_thread = threading.Thread
    popen_calls = []

    class ConstructorFailureThread:
        def __init__(self, *args, **kwargs):
            if kwargs.get("name") == "campuswatch-wevtutil-reader":
                raise RuntimeError("simulated reader constructor failure")
            self._thread = original_thread(*args, **kwargs)

    monkeypatch.setattr(agent.threading, "Thread", ConstructorFailureThread)
    monkeypatch.setattr(agent.subprocess, "Popen", lambda *args, **kwargs: popen_calls.append(args))
    with pytest.raises(RuntimeError, match="reader constructor failure"):
        agent.WindowsEventSource()._query("Security", None, 1, False)
    assert popen_calls == [] and not agent._WINDOWS_QUERY_GATE.locked()


def test_is_alive_interrupt_runs_cleanup_before_gate_release(monkeypatch):
    original_thread = threading.Thread
    alive_calls = 0

    class InterruptingAliveThread(original_thread):
        def is_alive(self):
            nonlocal alive_calls
            if self.name == "campuswatch-wevtutil-reader" and alive_calls == 0:
                alive_calls += 1
                raise KeyboardInterrupt()
            return super().is_alive()

    monkeypatch.setattr(agent.threading, "Thread", InterruptingAliveThread)
    process = None

    class FakeProcess:
        def __init__(self, _command, **_kwargs):
            nonlocal process
            process = self
            self.stdout = BytesIO(b"")
            self.wait_calls = 0
            self.killed = False

        def wait(self, timeout=None):
            self.wait_calls += 1
            return 0

        def kill(self):
            self.killed = True

    monkeypatch.setattr(agent.subprocess, "Popen", FakeProcess)
    source = agent.WindowsEventSource(timeout_seconds=1)
    with pytest.raises(KeyboardInterrupt):
        source._query("Security", None, 1, False)
    assert process is not None and process.killed and process.stdout.closed
    assert process.wait_calls == 2 and source._reader_unhealthy is False
    assert not agent._WINDOWS_QUERY_GATE.locked()


def test_stdout_property_interrupt_runs_cleanup_before_gate_release(monkeypatch):
    process = None

    class FakeProcess:
        def __init__(self, _command, **_kwargs):
            nonlocal process
            process = self
            self._stdout = BytesIO(b"")
            self.wait_calls = 0
            self.killed = False
            self.raise_main_access = True

        @property
        def stdout(self):
            if threading.current_thread() is threading.main_thread() and self.raise_main_access:
                self.raise_main_access = False
                raise KeyboardInterrupt()
            return self._stdout

        def wait(self, timeout=None):
            self.wait_calls += 1
            return 0

        def kill(self):
            self.killed = True

    monkeypatch.setattr(agent.subprocess, "Popen", FakeProcess)
    source = agent.WindowsEventSource(timeout_seconds=1)
    with pytest.raises(KeyboardInterrupt):
        source._query("Security", None, 1, False)
    assert process is not None and process.killed and process._stdout.closed
    assert process.wait_calls == 2 and source._reader_unhealthy is False
    assert not agent._WINDOWS_QUERY_GATE.locked()


@pytest.mark.parametrize(
    "event_batch,expected_cursor,expected_count",
    [
        ([security_event(6, channel="Unexpected")], 5, 0),
        ([security_event(6), security_event(7, channel="Unexpected")], 6, 1),
    ],
)
def test_run_agent_never_advances_past_un_normalizable_event(
    tmp_path, event_batch, expected_cursor, expected_count
):
    cfg = config(tmp_path)
    persisted = agent.DurableAgentState(cfg.state_path)
    persisted.initialize_cursor(agent.SECURITY_CHANNEL, 5)
    persisted.initialize_cursor(agent.DEFENDER_CHANNEL, 5)

    class StopAfterOnePass:
        stopped = False

        def is_set(self):
            return self.stopped

        def wait(self, _seconds):
            self.stopped = True
            return True

    class Source:
        def latest_record_id(self, _channel):
            return 5

        def read_after(self, channel, _cursor, _count):
            return event_batch if channel == agent.SECURITY_CHANNEL else []

    class API:
        def heartbeat(self):
            return {}

        def receipts(self, event_ids):
            return {"statuses": {event_id: "pending" for event_id in event_ids}}

        def ingest(self, events):
            return {"accepted_event_ids": [event["event_id"] for event in events]}

    class QuietLogger:
        def info(self, *_args):
            pass

        def warning(self, *_args):
            pass

    agent.run_agent(StopAfterOnePass(), cfg, source=Source(), api=API(), logger=QuietLogger())
    final_state = agent.DurableAgentState(cfg.state_path)
    assert final_state.cursor(agent.SECURITY_CHANNEL) == (0, expected_cursor)
    assert final_state.count() == expected_count
