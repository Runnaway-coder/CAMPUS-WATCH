from __future__ import annotations

import ipaddress
from collections import OrderedDict, deque
from threading import RLock

from .config import Settings
from .events import Detection, TelemetryEvent


class _WindowStore:
    """Bound key cardinality and event count; hot keys cannot grow without limit."""
    def __init__(self, capacity: int, max_events_per_key: int = 12_000,
                 max_total_events: int | None = None):
        self.capacity = capacity
        self.max_events_per_key = max_events_per_key
        self.max_total_events = max_total_events or max(10_000, min(250_000, capacity * 8))
        self.data: OrderedDict[object, deque] = OrderedDict()
        self._sum_keys: set[object] = set()
        self._sums: dict[object, int] = {}
        self.total_events = 0
        self.lock = RLock()

    def append(self, key: object, now: float, seconds: float, value: object,
               *, sum_value: bool = False) -> tuple[deque, int]:
        with self.lock:
            events = self.data.get(key)
            if events is None:
                events = deque()
                self.data[key] = events
            else:
                self.data.move_to_end(key)
            if sum_value:
                self._sum_keys.add(key)
                self._sums.setdefault(key, 0)

            cutoff = now - seconds
            while events and events[0][0] < cutoff:
                self._remove_oldest(key, events)
            while len(self.data) > self.capacity:
                evicted_key, evicted_events = self.data.popitem(last=False)
                self.total_events -= len(evicted_events)
                self._sum_keys.discard(evicted_key)
                self._sums.pop(evicted_key, None)
                if evicted_key == key:
                    events = deque()

            while len(events) >= self.max_events_per_key:
                self._remove_oldest(key, events)
            events.append((now, value))
            self.total_events += 1
            if key in self._sum_keys:
                self._sums[key] += int(value)

            while self.total_events > self.max_total_events and self.data:
                oldest_key, oldest_events = next(iter(self.data.items()))
                self._remove_oldest(oldest_key, oldest_events)
                if not oldest_events:
                    self.data.pop(oldest_key, None)
                    self._sum_keys.discard(oldest_key)
                    self._sums.pop(oldest_key, None)
            return events, self._sums.get(key, 0)

    def _remove_oldest(self, key: object, events: deque) -> None:
        _, value = events.popleft()
        self.total_events -= 1
        if key in self._sum_keys:
            self._sums[key] -= int(value)


class DetectorEngine:
    """Pure rule pipeline for normalized real telemetry. Unknown event types are safely ignored."""
    def __init__(self, settings: Settings):
        self.settings = settings
        cap = settings.state_capacity
        self._windows = _WindowStore(cap)
        self._cooldowns: OrderedDict[tuple, float] = OrderedDict()
        self._bindings: OrderedDict[tuple[str, str, str], tuple[str, float]] = OrderedDict()
        self._lock = RLock()

    @staticmethod
    def _epoch(event: TelemetryEvent) -> float:
        return event.observed_at.timestamp()

    def _cooldown_ready(self, key: tuple, now: float, seconds: int = 60) -> bool:
        with self._lock:
            previous = self._cooldowns.get(key, float("-inf"))
            if now - previous < seconds:
                return False
            self._cooldowns[key] = now
            self._cooldowns.move_to_end(key)
            while len(self._cooldowns) > self.settings.state_capacity:
                self._cooldowns.popitem(last=False)
            return True

    def _external_actor(self, address: str | None) -> bool:
        if not address or not self.settings.internal_networks:
            return False
        ip = ipaddress.ip_address(address)
        return ip.is_global and not any(ip in network for network in self.settings.internal_networks)

    def _detection(
        self, event: TelemetryEvent, rule: str, title: str, severity: str,
        target: str, evidence: str, confidence: float, *, actor_ip: str | None = None,
        actor_mac: str | None = None, response_eligible: bool = False,
    ) -> Detection:
        return Detection(rule, title, severity, actor_ip, target, evidence[:2000], event.observed_at,
                         event.source_type, event.sensor_id, actor_mac, confidence, response_eligible)

    def observe(self, event: TelemetryEvent) -> list[Detection]:
        now = self._epoch(event)
        kind = event.event_type
        found: list[Detection] = []

        if kind == "network.tcp.syn" and event.src_ip and event.dst_ip and event.dst_port:
            key = ("ports", event.sensor_id, event.source_type, event.src_ip, event.dst_ip)
            with self._windows.lock:
                ports, _ = self._windows.append(key, now, self.settings.port_scan_window_seconds,
                                                event.dst_port)
                distinct = {port for _, port in ports}
            if len(distinct) >= self.settings.port_scan_threshold and self._cooldown_ready(("PORT_SCAN", *key[1:]), now):
                found.append(self._detection(event, "PORT_SCAN", "TCP port-scan pattern", "HIGH", event.dst_ip,
                    f"{len(distinct)} distinct destination ports within {self.settings.port_scan_window_seconds}s",
                    0.90, actor_ip=event.src_ip, response_eligible=False))
            if event.dst_port in (22, 3389):
                key = ("authsyn", event.sensor_id, event.source_type,
                       event.src_ip, event.dst_ip, event.dst_port)
                with self._windows.lock:
                    attempts, _ = self._windows.append(key, now, 5, event.event_id)
                    count = len(attempts)
                if count >= self.settings.auth_failure_threshold and self._cooldown_ready(("NETWORK_BRUTE_FORCE", *key[1:]), now, 120):
                    found.append(self._detection(event, "NETWORK_BRUTE_FORCE", "Repeated authentication-service probes", "HIGH",
                        f"{event.dst_ip}:{event.dst_port}", f"{count} TCP SYNs in 5s; network probing is not proof of failed logins",
                        0.65, actor_ip=event.src_ip, response_eligible=False))

        elif kind == "endpoint.auth.failure":
            # Never merge source windows across sensors: untrusted telemetry must not
            # pre-seed the threshold of a trusted identity agent.
            account = event.metadata.get("target_user")
            account_key = str(account).strip().casefold()[:80] if isinstance(account, str) and account.strip() else ""
            if event.src_ip or account_key:
                actor_key = event.src_ip or f"account:{account_key}"
                key = ("authlog", event.sensor_id, event.source_type, actor_key, event.dst_ip or "unknown")
                with self._windows.lock:
                    events, _ = self._windows.append(key, now, self.settings.auth_failure_window_seconds,
                                                     event.event_id)
                    count = len(events)
                if count >= self.settings.auth_failure_threshold and self._cooldown_ready(("AUTH_FAILURE", *key[1:]), now, 120):
                    target = event.metadata.get("hostname") or event.dst_ip or "authentication service"
                    evidence = f"{count} failed authentication events within {self.settings.auth_failure_window_seconds}s"
                    if account_key:
                        evidence += f" for account {account_key[:80]}"
                    found.append(self._detection(event, "AUTH_FAILURE", "Repeated authentication failures", "HIGH",
                        str(target)[:253], evidence, 0.95, actor_ip=event.src_ip,
                        response_eligible=(event.src_ip is not None
                            and event.source_type in {"identity", "identity-agent"}
                            and event.sensor_id in self.settings.trusted_response_sensor_ids
                            and self._external_actor(event.src_ip))))

        elif kind == "network.arp.claim" and event.src_ip and event.src_mac:
            # ARP ownership is scoped to a single sensor/vantage; observations from
            # distinct capture points are not necessarily comparable.
            binding_key = (event.sensor_id, event.source_type, event.src_ip)
            with self._lock:
                prior = self._bindings.get(binding_key)
                self._bindings[binding_key] = (event.src_mac, now)
                self._bindings.move_to_end(binding_key)
                while len(self._bindings) > self.settings.state_capacity:
                    self._bindings.popitem(last=False)
            if (prior and now - prior[1] <= 300 and prior[0] != event.src_mac
                    and self._cooldown_ready(("ARP_CONFLICT", *binding_key), now, 120)):
                # The observed source IP is the claimed identity and can be the victim/gateway.
                # Do not treat it as an actor or allow automatic enforcement.
                found.append(self._detection(event, "ARP_CONFLICT", "Conflicting ARP ownership", "CRITICAL",
                    event.src_ip, f"Claimed IP moved from MAC {prior[0]} to {event.src_mac}; actor attribution is unknown",
                    0.90, actor_ip=None, actor_mac=event.src_mac))

        elif kind == "network.dns.query" and event.src_ip:
            key = ("dns", event.sensor_id, event.source_type, event.src_ip)
            with self._windows.lock:
                queries, _ = self._windows.append(key, now, 60, event.event_id)
                count = len(queries)
            large = (event.payload_bytes or 0) > self.settings.dns_payload_threshold_bytes
            frequent = count > self.settings.dns_query_threshold_per_minute
            if (large or frequent) and self._cooldown_ready(("DNS_ANOMALY", *key[1:]), now, 120):
                reason = f"query payload {event.payload_bytes} bytes" if large else f"{count} queries/minute"
                found.append(self._detection(event, "DNS_ANOMALY", "Unusual DNS query pattern", "HIGH",
                    event.dst_ip or "DNS resolver", f"{reason}; qname={event.query_name or 'unavailable'}",
                    0.60, actor_ip=event.src_ip))

        elif kind == "network.tcp.flow" and event.src_ip and event.dst_ip and event.bytes_out is not None:
            # bytes_out is a per-interval delta, not a cumulative counter.
            src = ipaddress.ip_address(event.src_ip)
            dst = ipaddress.ip_address(event.dst_ip)
            internal = self.settings.internal_networks
            if internal and any(src in net for net in internal) and not any(dst in net for net in internal):
                key = ("egress", event.sensor_id, event.source_type,
                       event.src_ip, event.dst_ip, event.src_port, event.dst_port)
                with self._windows.lock:
                    flow, total = self._windows.append(key, now, 300, event.bytes_out, sum_value=True)
                if total > self.settings.exfil_threshold_bytes and self._cooldown_ready(("EGRESS_VOLUME", *key[1:]), now, 300):
                    found.append(self._detection(event, "EGRESS_VOLUME", "High outbound data volume", "HIGH",
                        event.dst_ip, f"{total} bytes observed on a 5-minute outbound flow window; volume alone is not proof of exfiltration",
                        0.55, actor_ip=event.src_ip))

        elif kind == "wireless.deauth" and event.src_mac:
            approved = {mac.lower().replace("-", ":") for mac in self.settings.approved_ap_macs}
            if event.src_mac not in approved and self._cooldown_ready(
                ("WIFI_DEAUTH", event.sensor_id, event.source_type, event.src_mac), now, 60
            ):
                found.append(self._detection(event, "WIFI_DEAUTH", "Deauthentication frame from unregistered transmitter", "HIGH",
                    event.dst_mac or "broadcast", "802.11 monitor telemetry; transmitter is not in the approved AP registry",
                    0.85, actor_mac=event.src_mac))

        elif kind == "wireless.beacon" and event.bssid and event.ssid is not None:
            approved = set()
            for entry in self.settings.approved_aps:
                if "|" in entry:
                    ssid, bssid = entry.split("|", 1)
                    approved.add((ssid.strip(), bssid.strip().lower().replace("-", ":")))
            pair = (event.ssid, event.bssid)
            if pair not in approved and self._cooldown_ready(
                ("ROGUE_AP", event.sensor_id, event.source_type, *pair), now, 300
            ):
                found.append(self._detection(event, "UNREGISTERED_AP", "Unregistered wireless access point", "HIGH",
                    event.ssid, f"SSID/BSSID not in approved inventory: {event.ssid} / {event.bssid}",
                    0.70, actor_mac=event.bssid))

        elif kind == "security.alert":
            # Ingest an upstream NDR/EDR/SIEM alert without authorizing response.
            meta = event.metadata
            rule = str(meta.get("rule_id", "UPSTREAM_ALERT"))[:64].upper()
            severity = str(meta.get("severity", "MEDIUM")).upper()
            if severity not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                severity = "MEDIUM"
            evidence = str(meta.get("summary", "Upstream security alert"))[:1000]
            if self._cooldown_ready(("UPSTREAM", event.sensor_id, event.source_type, rule,
                                     event.src_ip, event.dst_ip), now, 60):
                found.append(self._detection(event, rule, "Upstream security alert", severity,
                    str(meta.get("hostname") or event.dst_ip or "unspecified")[:253], evidence, 0.75, actor_ip=event.src_ip))

        return found
