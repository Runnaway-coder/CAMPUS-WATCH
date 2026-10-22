from __future__ import annotations

import json
import os
import re
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from uuid import NAMESPACE_URL, uuid4, uuid5

from .events import TelemetryEvent


class SensorState:
    def __init__(self, name: str):
        self.name = name
        self._lock = threading.Lock()
        self.state = "stopped"
        self.detail = "Not started"
        self.started_at: str | None = None

    def set(self, state: str, detail: str) -> None:
        with self._lock:
            self.state, self.detail = state, detail[:300]
            if state == "running" and self.started_at is None:
                self.started_at = datetime.now(timezone.utc).isoformat()

    def health(self) -> dict:
        with self._lock:
            return {"name": self.name, "state": self.state, "detail": self.detail,
                    "started_at": self.started_at}


class PacketCaptureSensor:
    """Scapy/libpcap adapter. Capture access is OS-driver dependent (Npcap/BPF/libpcap)."""
    def __init__(self, sensor_id: str, interface: str, packet_filter: str,
                 submit: Callable[[TelemetryEvent], bool]):
        self.sensor_id = sensor_id
        self.interface = interface
        self.packet_filter = packet_filter
        self.submit = submit
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.state = SensorState(f"packet:{interface}")
        self.packets = 0
        self.events_accepted = 0
        self.events_dropped = 0
        self.events_failed = 0
        self.last_error = ""

    def start(self) -> None:
        if self.thread and self.thread.is_alive():
            return
        self.stop_event.clear()
        self.state.set("starting", f"Opening authorized interface {self.interface}")
        self.thread = threading.Thread(target=self._run, name=f"cw-packet-{self.interface}", daemon=True)
        self.thread.start()

    def stop(self, timeout: float = 5) -> None:
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout)
            if self.thread.is_alive():
                self.state.set("failed", "Packet capture did not stop before its timeout")
                raise RuntimeError("Packet-capture sensor did not stop before its timeout")
        if self.state.health()["state"] != "failed":
            self.state.set("stopped", "Capture stopped")

    def _emit(self, **values) -> None:
        base = {"sensor_id": self.sensor_id, "source_type": "network",
                "observed_at": datetime.now(timezone.utc), "event_id": uuid4()}
        try:
            base.update(values)
            event = TelemetryEvent(**base)
            if self.submit(event):
                self.events_accepted += 1
                if self.events_dropped:
                    self.state.set("degraded", f"Capture queue previously dropped {self.events_dropped} event(s)")
            else:
                self.events_dropped += 1
                self.state.set("degraded", f"Local event queue full; {self.events_dropped} captured event(s) dropped")
        except Exception as exc:
            self.events_dropped += 1
            self.last_error = f"normalization: {type(exc).__name__}"
            self.state.set("degraded", f"Could not normalize {self.events_dropped} captured event(s)")

    def processing_failed(self, error: Exception) -> None:
        self.events_failed += 1
        self.last_error = f"pipeline processing: {type(error).__name__}"
        self.state.set("degraded", f"{self.events_failed} accepted packet event(s) failed processing")

    def _run(self) -> None:
        try:
            from scapy.all import (  # type: ignore
                ARP,
                DNS,
                DNSQR,
                IP,
                TCP,
                UDP,
                Dot11,
                Dot11Beacon,
                IPv6,
                sniff,
            )
        except ImportError:
            self.state.set("failed", "Scapy is not installed")
            return

        def inspect(packet) -> None:
            self.packets += 1
            try:
                if packet.haslayer(ARP) and int(packet[ARP].op) == 2:
                    arp = packet[ARP]
                    self._emit(event_type="network.arp.claim", src_ip=str(arp.psrc), src_mac=str(arp.hwsrc))
                ip_layer = packet[IP] if packet.haslayer(IP) else packet[IPv6] if packet.haslayer(IPv6) else None
                if ip_layer is not None and packet.haslayer(TCP):
                    tcp = packet[TCP]
                    src, dst = str(ip_layer.src), str(ip_layer.dst)
                    flags = int(tcp.flags)
                    if flags & 0x02 and not flags & 0x10:
                        self._emit(event_type="network.tcp.syn", src_ip=src, dst_ip=dst,
                                   src_port=int(tcp.sport), dst_port=int(tcp.dport), protocol="tcp")
                    length = int(getattr(ip_layer, "len", 0) or len(packet))
                    self._emit(event_type="network.tcp.flow", src_ip=src, dst_ip=dst,
                               src_port=int(tcp.sport), dst_port=int(tcp.dport), protocol="tcp",
                               bytes_out=max(0, length))
                if ip_layer is not None and packet.haslayer(UDP) and packet.haslayer(DNS) and packet.haslayer(DNSQR):
                    dns = packet[DNS]
                    if int(getattr(dns, "qr", 1)) == 0:
                        question = packet[DNSQR]
                        qname = question.qname.decode("utf-8", errors="replace").rstrip(".") if isinstance(question.qname, bytes) else str(question.qname).rstrip(".")
                        self._emit(event_type="network.dns.query", src_ip=str(ip_layer.src), dst_ip=str(ip_layer.dst),
                                   src_port=int(packet[UDP].sport), dst_port=int(packet[UDP].dport), protocol="udp",
                                   payload_bytes=len(bytes(dns)), query_name=qname)
                if packet.haslayer(Dot11):
                    dot11 = packet[Dot11]
                    if int(dot11.type) == 0 and int(dot11.subtype) == 12 and dot11.addr2:
                        self._emit(event_type="wireless.deauth", source_type="wireless", src_mac=str(dot11.addr2), dst_mac=str(dot11.addr1 or "ff:ff:ff:ff:ff:ff"))
                    if packet.haslayer(Dot11Beacon) and dot11.addr3:
                        ssid = ""
                        elt = packet.getlayer("Dot11Elt")
                        while elt is not None:
                            if getattr(elt, "ID", None) == 0:
                                raw = getattr(elt, "info", b"")
                                ssid = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
                                break
                            elt = elt.payload.getlayer("Dot11Elt") if getattr(elt, "payload", None) else None
                        self._emit(event_type="wireless.beacon", source_type="wireless", ssid=ssid,
                                   bssid=str(dot11.addr3))
            except Exception as exc:
                self.last_error = f"packet parse: {type(exc).__name__}"

        self.state.set("running", f"Capturing live packets on {self.interface}")
        while not self.stop_event.is_set():
            try:
                sniff(iface=self.interface, filter=self.packet_filter or None, store=False,
                      prn=inspect, timeout=1)
            except Exception as exc:
                self.last_error = type(exc).__name__
                self.state.set("failed", f"Capture failed ({self.last_error}); verify interface, privileges and pcap driver")
                return
        self.state.set("stopped", "Capture stopped")

    def health(self) -> dict:
        result = self.state.health()
        result.update({"interface": self.interface, "packets_seen": self.packets,
                       "events_accepted": self.events_accepted, "events_dropped": self.events_dropped,
                       "events_failed": self.events_failed,
                       "last_error": self.last_error or None})
        return result


class SSHAuthLogSensor:
    """Linux OpenSSH auth-log adapter. Other OSes forward normalized auth events to the API."""
    _PATTERN = re.compile(r"Failed (?:password|publickey).*? from (?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?")

    def __init__(self, sensor_id: str, path: str, submit: Callable[[TelemetryEvent], bool],
                 cursor_path: str = "./data/campuswatch-ssh.cursor"):
        self.sensor_id, self.path, self.submit = sensor_id, Path(path), submit
        self.cursor_path = Path(cursor_path)
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.state = SensorState(f"ssh-log:{path}")
        self.events_accepted = 0
        self.events_dropped = 0
        self.events_failed = 0
        self.backpressure_retries = 0
        self.oversized_lines = 0
        self.cursor_resets = 0
        self._file_generation = 0
        self._shutdown_deadline = 0.0
        self._lines_since_checkpoint = 0

    def start(self) -> None:
        if self.thread and self.thread.is_alive():
            return
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._run, name="cw-ssh-auth-log", daemon=True)
        self.thread.start()

    def stop(self, timeout: float = 5) -> None:
        self._shutdown_deadline = time.monotonic() + timeout
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout)
            if self.thread.is_alive():
                self.state.set("failed", "Log tail did not stop before its deadline; inspect pending telemetry")
                raise RuntimeError("SSH auth-log sensor did not stop before its timeout")
        if self.state.health()["state"] != "failed":
            self.state.set("stopped", "Log tail stopped")

    def _submit_with_backpressure(self, event: TelemetryEvent) -> bool:
        while True:
            if self.submit(event):
                self.events_accepted += 1
                if self.backpressure_retries:
                    self.state.set("degraded", f"Queue pressure caused {self.backpressure_retries} retry(s); event accepted")
                return True
            self.backpressure_retries += 1
            self.state.set("degraded", f"Event queue full; holding auth event and retrying ({self.backpressure_retries})")
            if self.stop_event.is_set() and time.monotonic() >= self._shutdown_deadline:
                self.events_dropped += 1
                self.state.set("failed", f"Shutdown deadline reached; {self.events_dropped} auth event(s) not queued")
                return False
            time.sleep(0.05)

    def processing_failed(self, error: Exception) -> None:
        self.events_failed += 1
        self.state.set("degraded", f"Processing failed for {self.events_failed} auth event(s); source line will be retried ({type(error).__name__})")

    def _cursor_offset(self, identity: tuple[int, int], file_size: int) -> tuple[int, int] | None:
        if not self.cursor_path.exists():
            return None
        try:
            saved = json.loads(self.cursor_path.read_text(encoding="utf-8"))
            if not isinstance(saved, dict):
                return 0, 0
            if (saved.get("device"), saved.get("inode")) != identity:
                return 0, 0
            offset = int(saved.get("offset", -1))
            generation = max(0, int(saved.get("generation", 0)))
            if 0 <= offset <= file_size:
                return offset, generation
            return 0, generation + 1
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            # Replaying from the start is safe because event IDs are derived from file identity and offset.
            return 0, 0

    def _save_cursor(self, identity: tuple[int, int], offset: int, generation: int) -> None:
        self.cursor_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.cursor_path.with_name(self.cursor_path.name + ".tmp")
        with temporary.open("w", encoding="utf-8") as cursor_file:
            json.dump({"device": identity[0], "inode": identity[1], "offset": offset,
                       "generation": generation}, cursor_file)
            cursor_file.flush()
            os.fsync(cursor_file.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, self.cursor_path)

    def _event_id(self, identity: tuple[int, int], offset: int, generation: int):
        return uuid5(NAMESPACE_URL,
                     f"campuswatch-ssh:{self.sensor_id}:{identity[0]}:{identity[1]}:{generation}:{offset}")

    @staticmethod
    def _read_bounded_line(handle, max_bytes: int = 65_536) -> tuple[bytes, bool]:
        """Read one line in binary so cursor offsets stay byte-exact on every platform.

        Text-mode tell()/seek() return opaque cookies and newline translation changes the
        measured length (LF vs CRLF), which silently corrupts resume offsets on Windows.
        """
        line = handle.readline(max_bytes)
        if len(line) < max_bytes or line.endswith(b"\n"):
            return line, False
        while True:
            remainder = handle.readline(max_bytes)
            if not remainder or remainder.endswith(b"\n"):
                return b"", True

    def _run(self) -> None:
        self.state.set("starting", f"Waiting for configured log {self.path}")
        handle = None
        identity = None
        last_size = 0
        try:
            while not self.stop_event.is_set():
                try:
                    stat = self.path.stat()
                    current_identity = (stat.st_dev, stat.st_ino)
                except FileNotFoundError:
                    current_identity = None

                if handle is None:
                    if current_identity is None:
                        self.stop_event.wait(1)
                        continue
                    try:
                        handle = self.path.open("rb")
                    except FileNotFoundError:
                        continue
                    identity = current_identity
                    cursor_state = self._cursor_offset(identity, stat.st_size)
                    if cursor_state is None:
                        self._file_generation = 0
                        handle.seek(0, 2)  # On first install, tail new entries rather than replaying all history.
                    else:
                        offset, self._file_generation = cursor_state
                        handle.seek(offset)
                    last_size = stat.st_size
                    self._save_cursor(identity, handle.tell(), self._file_generation)
                    self.state.set("running", "Tailing Linux OpenSSH authentication failures")
                elif current_identity == identity:
                    if stat.st_size < last_size or stat.st_size < handle.tell():
                        self._file_generation += 1
                        self.cursor_resets += 1
                        handle.seek(0)
                        self._save_cursor(identity, 0, self._file_generation)
                        self.state.set("degraded", f"Detected same-inode log truncation; cursor reset {self.cursor_resets}")
                    last_size = stat.st_size
                line_start = handle.tell()
                line, oversized = self._read_bounded_line(handle)
                if not line:
                    if oversized:
                        self.oversized_lines += 1
                        self.state.set("degraded", f"Skipped oversized auth-log line(s): {self.oversized_lines}")
                        self._save_cursor(identity, handle.tell(), self._file_generation)
                        self._lines_since_checkpoint = 0
                        continue
                    if current_identity != identity:
                        handle.close()
                        handle = None
                        identity = None
                        continue
                    self.stop_event.wait(0.2)
                    continue
                match = self._PATTERN.search(line.decode("utf-8", "replace"))
                if match:
                    try:
                        event = TelemetryEvent(sensor_id=self.sensor_id, source_type="identity",
                            event_type="endpoint.auth.failure", src_ip=match.group("ip"),
                            dst_port=22, protocol="ssh", observed_at=datetime.now(timezone.utc),
                            event_id=self._event_id(identity, line_start, self._file_generation))
                        if not self._submit_with_backpressure(event):
                            return
                    except ValueError:
                        self.events_dropped += 1
                        self.state.set("degraded", f"Skipped invalid auth-log event(s): {self.events_dropped}")
                        self._save_cursor(identity, handle.tell(), self._file_generation)
                        continue
                    self._save_cursor(identity, handle.tell(), self._file_generation)
                    self._lines_since_checkpoint = 0
                else:
                    self._lines_since_checkpoint += 1
                    if self._lines_since_checkpoint >= 64:
                        self._save_cursor(identity, handle.tell(), self._file_generation)
                        self._lines_since_checkpoint = 0
        except Exception as exc:
            self.state.set("failed", f"Authentication log adapter failed ({type(exc).__name__})")
        finally:
            if handle:
                handle.close()

    def health(self) -> dict:
        result = self.state.health()
        result.update({"events_accepted": self.events_accepted, "events_dropped": self.events_dropped,
                       "backpressure_retries": self.backpressure_retries,
                       "events_failed": self.events_failed, "cursor_resets": self.cursor_resets,
                       "oversized_lines": self.oversized_lines})
        return result
