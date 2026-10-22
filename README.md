# CampusWatch Enterprise

**Current release: v1.1.0** — real network and endpoint telemetry ingestion for security operations. This rebuild removes the synthetic attack/demo workflow and its hard-coded incident generators. It provides a versioned event contract, local packet and authentication-log adapters, a bounded processing pipeline, persistent incident/audit records, a named-operator console, upstream SIEM/NDR/EDR ingestion, notification adapters, and a safety-gated Linux response adapter.

v1.1.0 adds server-enforced **per-person roles** (viewer, analyst, responder, admin), **suppression rules** with optional expiry, a **campus identity map** (IP → owner, asset, location), conservative **MITRE ATT&CK** context for the built-in rules, and sign-in throttling. See [`CHANGELOG.md`](CHANGELOG.md).

This is production-oriented software, **not a certification that a deployment is operationally safe or has complete visibility**. Enterprise validation depends on the selected operating systems, capture drivers, network taps, identity/security platforms, change controls, and the organization's test environment.

## What's new in 1.1.0

| Area | Change |
|---|---|
| Access | `CW_USERS_JSON` maps operator names to individual tokens and roles. Roles are cumulative: `viewer` < `analyst` < `responder` < `admin`. The API returns 403 before any state change. |
| Accountability | Audit entries record the authenticated username and role instead of a generic operator label. The break-glass `CW_OPERATOR_TOKEN` remains an admin fallback. |
| Tuning | Suppressions are scoped to one rule and one entity (`source_ip`, `target`, `sensor_id`, `actor_mac`) with an optional expiry. Matching detections are audited, not raised. Managed in **Tuning & identity**. |
| Context | Admin-maintained identity entries attach owner, asset, and location to an IP. Incident list, detail, and export are enriched; search matches identity fields. |
| ATT&CK | Built-in detections carry a conservative tactic/technique mapping. Upstream NDR/EDR rules keep their own taxonomy. |
| Hardening | Sign-in throttling (5 failures / 5 minutes → 5-minute lockout with `Retry-After`), constant-time token comparison, cross-platform test fixes, and a GitHub Actions workflow. |
| Storage | Schema **v6** adds `suppressions` and `asset_identity`. Migration is additive and transactional. |

The accurate event/presentation kit (deck, script, runbook, demo traffic generator) is in [`presentation/`](presentation/README.md). It supersedes the earlier v0.9 slide claims.

## Deployment model and cross-platform support

CampusWatch has a vendor-neutral Python core and versioned HTTP telemetry API. Sensors may be deployed on Linux, Windows, or macOS if they can emit the canonical contract. The included Scapy sensor uses the platform's packet-capture driver (libpcap on supported Unix systems, Npcap on Windows). Interface names, raw-capture permissions, VLAN visibility, Wi-Fi monitor mode, and driver behavior are OS- and hardware-specific. The built-in SSH auth-log tailer is Linux-oriented; Windows security logs, macOS unified logging, cloud audit logs, EDRs, firewalls, and enterprise NDR/SIEM products should forward normalized events through `/api/v1/events` or receive dedicated tested adapters.

Passive SPAN/TAP sensors **observe only**; they cannot block traffic merely because a dashboard is reachable. The included active response adapter is Linux nftables only, intended only for a separately authorized inline gateway. It is disabled by default, uses dry-run by default, validates IPv4/IPv6 and explicit CIDR allowlists, and reports `PLANNED`, `APPLIED`, `FAILED`, or `UNSUPPORTED`. It never pretends to support Windows Firewall, macOS PF, wireless controller, SDN, or vendor gateways. Add a concrete adapter for a platform and validate it in a disposable lab before exposing its action.

The sign-in animation takes visual cues from the [Anime.js homepage](https://animejs.com/)—staged typography and SVG motion—using an original CampusWatch signal-orbit graphic with local CSS/SVG only. It is responsive, keyboard-accessible, and respects reduced-motion preferences. No Anime.js package or reference-site assets are bundled.

## Architecture

```text
Linux/Windows/macOS host agents · network sensors · firewall/NDR/EDR/SIEM APIs
                                 │ TLS + per-sensor credential
                                 ▼
                      Versioned TelemetryEvent v1
                                 │ validation · time bounds
                                 ▼
                        Bounded event queue
                                 │ bounded retries · bounded detector state · local replay cache
                                 ▼
                         Pure detector engine
                                 │
                                 ▼
                      SQLite incidents/audit
                    ┌────────────┴────────────┐
                    ▼                         ▼
       Operator-only REST + one-use WS   Bounded notification queue
                    │                         │
                    ▼                         ▼
       Accessible operator console       Webhook / STARTTLS email
                    │
                    ▼
        Policy-gated optional nftables adapter
```

### Project layout

```text
app/
  config.py       validated configuration and fail-closed startup checks
  events.py       versioned normalized telemetry and detection models
  detection.py    bounded, platform-independent detection rules
  pipeline.py     bounded queue, three-attempt processing, replay suppression
  database.py     SQLite schema v6 (incidents, audit, suppressions, identity, receipts)
  sensors.py      Scapy/pcap + Linux SSH auth-log adapters
  firewall.py     truthful, dry-run-first Linux nftables response adapter
  notifiers.py    isolated webhook and STARTTLS/SMTPS notification adapters
  security.py     identity/role model, operator/sensor auth, throttle, WS tickets
  mitre.py        conservative ATT&CK mapping for built-in detections
  main.py         HTTP/WebSocket composition and lifecycle
  web/            static accessible responsive operator UI
config/           deployment samples
 tests/           contract, security, pipeline, detector, DB, UI regression tests
```

## Data flow and event API

Every event uses schema version `1.0`. Required fields are `sensor_id`, `source_type` and `event_type`; IDs are UUIDs, timestamps are timezone-aware, IP and MAC addresses are parsed/normalized, metadata is capped, unknown keys and unknown event types are rejected. Supported event types are:

| Event type | Purpose | Normalized inputs |
|---|---|---|
| `network.tcp.syn` | TCP port-scan heuristic and service-probe signal | source/target IP, source/destination port |
| `endpoint.auth.failure` | Confirmed authentication failures from host logs/agents | source IP, target/auth service |
| `network.arp.claim` | ARP address ownership changes | claimed IP and announcing MAC; never treated as actor-IP attribution |
| `network.dns.query` | DNS query size/rate anomaly heuristic | source/resolver IP, qname, payload bytes |
| `network.tcp.flow` | Outbound data-volume heuristic | source/destination IP and interval byte delta |
| `wireless.deauth` | Wireless monitor event | transmitter and target MAC |
| `wireless.beacon` | Access-point inventory | SSID and BSSID |
| `security.alert` | Upstream NDR/EDR/SIEM alert | upstream rule/severity/summary metadata |

`POST /api/v1/events` accepts `{ "events": [...] }`, `X-Sensor-ID`, and `Authorization: Bearer <sensor-specific token>`. Each event ID is replay-suppressed. **202 Accepted** means queued in memory, not processed or durably committed. Poll `GET /api/v1/events/{event_id}/receipt` with the same sensor credentials; retain and replay events reported as `pending`. The queue is bounded; overload is explicitly returned with retry IDs/`Retry-After`. Pipeline processing retries transient failures up to three attempts; if all fail, the receipt remains pending and the sensor-specific processing failure is visible. Align sensor clocks with NTP; events older than 7 days or more than 5 minutes in the future are rejected.

Example event (send with `curl --data-binary @event.json`, not against an untrusted endpoint):

```json
{
  "events": [{
    "schema_version": "1.0",
    "event_id": "22222222-2222-4222-8222-222222222222",
    "sensor_id": "edge-lab-01",
    "source_type": "endpoint-agent",
    "event_type": "endpoint.auth.failure",
    "observed_at": "2026-10-04T12:00:00Z",
    "src_ip": "198.51.100.44",
    "dst_ip": "10.20.1.4",
    "dst_port": 22,
    "protocol": "ssh",
    "metadata": {"provider_event_id": "auth-log-offset-12345"}
  }]
}
```

Send the event only to your approved CampusWatch host; keep the sensor token in a secret manager:

```bash
curl --fail-with-body --data-binary @event.json \
  -H 'Content-Type: application/json' -H "X-Sensor-ID: $CW_SENSOR_ID" \
  -H "Authorization: Bearer $CW_SENSOR_TOKEN" "$CW_API_BASE_URL/api/v1/events"
curl --fail-with-body -H "X-Sensor-ID: $CW_SENSOR_ID" \
  -H "Authorization: Bearer $CW_SENSOR_TOKEN" \
  "$CW_API_BASE_URL/api/v1/events/22222222-2222-4222-8222-222222222222/receipt"
```

### Caching and throughput boundaries

- Request bodies are bounded at the ASGI boundary, including chunked requests; the reverse proxy should independently enforce body, rate and timeout limits.
- The worker is a fixed-capacity FIFO with at most three attempts per accepted event. A bounded local LRU suppresses hot replays; SQLite receipts provide restart-safe replay suppression **after successful processing** and are retained for at least eight days. Detector windows cap each key at 12,000 events and all windows together at a capacity-derived global limit (max 250,000); rolling egress byte totals are O(1) per event. Permanent failures increment global and per-sensor counters; local adapter health becomes degraded. SQLite uses WAL and `synchronous=FULL` for stronger commit durability, at the cost of write latency; load-test the target storage before setting an SLO.
- Aggregate dashboard metrics and filter-aware incident totals are cached for up to two seconds and invalidated on incident writes. The operator UI pages incidents by indexed stable-ID cursors; legacy numeric offsets are capped at 10,000. `/api/incidents/export` returns at most 500 records and explicitly marks `truncated`, `total`, and a warning when the instance holds more; use cursor-paginated `/api/incidents` responses (`X-Next-Cursor`, `X-Has-More`, `X-Total-Count`) for complete retrieval. Incident detail/list responses are not retained in a browser cache.
- WebSocket fan-out is capped at 100 active connections with concurrent per-client serialized sends/timeouts; the browser debounces event-burst refreshes.
- For sustained high event rates or multiple API workers, do not increase SQLite queues blindly. Move ingestion to a durable broker with consumer-group partitioning, PostgreSQL/partitioned storage, transactional incident/outbox writes, and measured horizontal detector workers. This build claims no throughput SLO.

## Detection semantics (heuristics; evaluate on your traffic first)

- **Port scan:** 15 or more distinct destination ports, per source and target, in the configured 3-second window by default. State and cooldowns are isolated per sensor/source vantage, not combined across sensors. This is a rule heuristic, not a guarantee of detection.
- **Authentication attack:** a host/identity sensor must supply actual failed-login events. TCP SYNs to SSH/RDP are merely labelled service-probing evidence and are never presented as confirmed authentication failures.
- **ARP conflict:** ownership baselines are scoped to a single sensor/source vantage. Alerts identify the claimed IP and observed MAC separately. The claimed IP is not designated as the attacker and the detector does not mark the event eligible for automatic blocking.
- **DNS anomaly:** payload-size and query-rate indicators do not prove DNS tunnelling or data theft.
- **Egress volume:** sums interval byte deltas within a five-minute flow key and only evaluates when `CW_INTERNAL_CIDRS` defines known internal ranges. High egress volume is not proof of exfiltration.
- **Wireless:** requires a compatible monitor-mode adapter/driver. It is not a feature of ordinary Ethernet packet capture.
- **Upstream security alerts:** retain upstream identity/evidence as a normalized incident; no automatic response is inferred.

Each detector window and cooldown is isolated by sensor and source type so duplicate/overlapping sensors cannot accidentally combine traffic into one alert or suppress another vantage. Cross-source/campus-wide correlation requires an explicit fusion layer and must preserve which sensors contributed. Severity and confidence are evidence summaries for triage; neither is a calibrated probability. Test thresholds, precision/recall, alert fatigue, packet loss, clock skew, and queue saturation with authorized representative data.

## Security and data handling

- Operator reads and mutations require `Authorization: Bearer ...`; production startup fails unless operator and per-sensor credentials are configured. Use random independent secrets (32+ characters in production). Named accounts come from `CW_USERS_JSON` (username → token and role); their tokens must be unique and at least 32 characters in production. Every mutating endpoint checks the role's permission before changing state, and audit rows name the authenticated user. Failed operator sign-ins are throttled per client address (`CW_AUTH_MAX_ATTEMPTS` within `CW_AUTH_WINDOW_SECONDS`, then locked for `CW_AUTH_LOCKOUT_SECONDS`) and return `Retry-After`. The browser retains its operator token in page memory only; it does not store it in localStorage or embed it in source. Sign out/unload clears it. This is local token-based RBAC, not SSO/MFA.
- WebSocket connections require an operator-authenticated **single-use short-lived ticket**; no bearer token is exposed in a URL. API reads are not anonymous.
- Sensor identities have individual tokens and cannot read incidents or use operator endpoints.
- Event and notification work use independent bounded queues. Notification pressure is audited instead of spawning unbounded tasks; delivery remains best-effort until a durable outbox/retry service is added.
- The SSH log adapter checkpoints file identity/offset atomically only after a durable processed receipt and retries the same auth record under queue pressure; stable event IDs make crash replay idempotent. It detects same-inode shrink/copy-truncate, resets the cursor with a new replay-ID generation, and exposes `cursor_resets`; prefer rename/create log rotation, because truncation and rewrite faster than the polling interval cannot be perfectly distinguished. Linux packet capture cannot backpressure the network: queue overflow is counted; processing failures receive three attempts and then increment `events_failed` and degrade the sensor. Packet-derived events ultimately rejected/lost by the local source cannot be recovered; measure this loss and use a durable external flow/event source where complete evidence is required.
- SMTP SSL/STARTTLS use a system trust store with certificate-chain and hostname verification; webhook redirect following is disabled. Configure only approved webhook hosts and outbound network policy; the application does not provide an organization-specific egress/SSRF allowlist.
- Operator block/unblock and automatic blocks persist a `PENDING` action intent before calling nftables; block intents include a durable absolute expiry, including recovery of legacy pending actions that lacked one. `CW_BLOCK_MINUTES` is validated from 1 to 1,440 minutes, and the live timeout is derived from the remaining persisted lifetime. Operator intent writes and enforcement run under one action lock; startup/periodic reconciliation re-reads the latest expiry under that lock, retries pending intents, expires old actions, and restores active set entries after nftables state loss using only the original remaining TTL. Repeated nftables blocks atomically refresh the set-element timeout, and direct/pending blocks cannot shorten a later active expiry for the same IP. A live operator unblock is intentionally **IP-wide**: it durably stages unblocks for every active or pending block intent for that IP, then marks them complete after the firewall confirms removal; a newer block cancels any stale pending unblock. The UI confirmation explains this scope. If auto-block is disabled before recovery, pending automatic actions are canceled; already-applied blocks retain their original expiry unless live enforcement is disabled, in which case they are marked cancelled and not restored.
- Incidents, audit records and persisted replay receipts are purged on a 15-minute maintenance cycle using the configured retention values. This cleanup is not a backup, legal hold, deletion-approval workflow, or guaranteed secure erasure.
- CORS is disabled unless explicitly configured. Production origins must be HTTPS. Serve behind TLS, restrict network reachability, and use your identity provider/reverse proxy controls if required by organizational policy.
- Logs intentionally exclude query strings, authorization headers and event payloads. Incident database files are permission-restricted where supported. Apply encryption-at-rest, backup, legal retention, deletion, privacy, and access-review policies at deployment.
- Auto-blocking requires explicit settings, a live-capable adapter, a non-empty protected-address allowlist, explicitly trusted sensor IDs (`CW_TRUSTED_RESPONSE_SENSOR_IDS`), internal routing policy, written authorization, firewall change approval, recovery procedure, and isolated-environment verification. Only trusted identity-source authentication events on global, out-of-inventory IPs are response candidates; network scans and heuristics are never auto-blocked. Keep it off until all preconditions are complete.

## Start locally

Python 3.11+ is recommended. The current API uses Pydantic 2 and FastAPI. This is local application startup, **not** evidence a packet sensor is receiving traffic.

```bash
python -m venv .venv
. .venv/bin/activate                 # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install --require-hashes -r requirements-prod.lock
# Tests/lint only: pip install --require-hashes -r requirements-dev.lock
# Optional Scapy packet capture on an authorized sensor node: pip install --require-hashes -r requirements-sensor.lock
cp .env.example .env                # edit secrets; never commit .env
python -c 'import secrets; print(secrets.token_urlsafe(48))'  # use as a new operator secret
# Set CW_OPERATOR_TOKEN in .env to a separately generated secret (16+ chars local; 32+ production).
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`, enter the operator token, and expect empty live data until real event sensors are connected. A Windows device appears in **Sensors & data → Managed Windows devices** only after an approved agent authenticates and sends its heartbeat. The API exposes no `/api/simulate/*` route; no sample attacks or fabricated packet counts are generated.

### Production settings checklist

1. Set `CW_PRODUCTION=true`, `CW_ORGANIZATION`, `CW_NODE_ID`, durable `CW_DATABASE`, and a separately generated `CW_OPERATOR_TOKEN` (32+ random characters). Define `CW_USERS_JSON` so everyday work uses named accounts rather than the break-glass token: `{"amir":{"token":"<32+ chars>","role":"analyst"}}`. Optionally tune `CW_AUTH_MAX_ATTEMPTS` (default 5), `CW_AUTH_WINDOW_SECONDS` (300), and `CW_AUTH_LOCKOUT_SECONDS` (300).
2. Define `CW_SENSOR_TOKENS_JSON` as a JSON map from remote sensor IDs to independent 32+ character secrets. Provision each secret securely; never share a fleet-wide identity. Every configured remote sensor **must** have an explicit source-type mapping in `CW_SENSOR_SOURCE_TYPES_JSON`, even when auto-block is disabled; unmapped identities are rejected at startup and ingestion. Windows endpoint sensors must map to `endpoint-agent`, while identity sensors must be explicitly mapped to `identity` or `identity-agent` before they can be trusted for auto-response. Only those identity types can produce an auto-block-eligible actor; an `endpoint`/`endpoint-agent` sensor remains ineligible even if its ID is accidentally listed as trusted. The local SSH tailer ID is `<CW_NODE_ID>:ssh-auth-log` and can be mapped/trusted without an unused API token. When auto-block is enabled, every configured enabled local sensor must also have a source-type map; auth-failure windows are isolated by sensor/source, and ingestion rejects source types not assigned to the authenticated remote sensor.
3. Set `CW_ALLOWED_ORIGINS` only to the HTTPS dashboard origin, configure a TLS-terminating reverse proxy/WAF/rate limit, and restrict network routes to trusted operators/sensors.
   The FastAPI process does **not** itself reject cleartext operator/API requests: never expose Uvicorn directly, block direct access to its port, and verify HTTPS enforcement at the trusted proxy before deployment.
4. Add only authorized interfaces to `CW_PACKET_INTERFACES`; install and validate libpcap/Npcap and capture permissions. Capture sensor IDs are generated as `<node>:packet-<safe-name>-<hash>` so native interface paths remain within the event schema. Configure `CW_SSH_LOG_PATH` only when applicable; its ID is `<node>:ssh-auth-log`. For Wi-Fi, configure compatible monitor-mode interfaces separately using `CW_WIRELESS_INTERFACES`.
5. Define `CW_INTERNAL_CIDRS`, `CW_RESPONSE_ALLOWLIST_CIDRS`, approved APs, and alerting endpoints from the enterprise's reviewed asset inventory.
6. Keep `CW_FIREWALL_ENABLED=false`, `CW_AUTO_BLOCK=false`, and `CW_FIREWALL_DRY_RUN=true` for initial observation. Validate detection and adapter plans on a test VLAN before controlled enforcement.
7. Set database backup, monitoring, retention, incident escalation, key rotation, and disaster recovery procedures.

Docker Compose binds to localhost, runs non-root with a read-only container filesystem, drops all capabilities, and grants no network capture or firewall privileges. This is intentional; deploy packet sensors as separately permissioned agents or explicitly designed OS-specific service units. Do not casually add `NET_ADMIN`, host networking, or privileged containers to “make it work.”

## Configuration reference

| Variable | Default | Purpose |
|---|---|---|
| `CW_PRODUCTION` | `false` | Enables production startup checks |
| `CW_OPERATOR_TOKEN` | empty | Break-glass operator access, treated as admin (must be set; 32+ chars in production) |
| `CW_USERS_JSON` | `{}` | Named operator accounts: `{"name":{"token":"…","role":"viewer\|analyst\|responder\|admin"}}`; tokens must be unique |
| `CW_AUTH_MAX_ATTEMPTS` | `5` | Failed sign-ins allowed per client address inside the window |
| `CW_AUTH_WINDOW_SECONDS` | `300` | Window for counting failed sign-ins |
| `CW_AUTH_LOCKOUT_SECONDS` | `300` | Lockout duration after the limit is exceeded |
| `CW_SENSOR_TOKENS_JSON` | `{}` | Per-sensor token map (required in production) |
| `CW_SENSOR_SOURCE_TYPES_JSON` | `{}` | Per-sensor source-type allowlist; every configured remote sensor must be mapped even when auto-block is disabled |
| `CW_TRUSTED_RESPONSE_SENSOR_IDS` | empty | Remote or local sensor IDs trusted as candidate sources for automatic response (required if enabled) |
| `CW_DATABASE` | `./data/campuswatch.sqlite3` | Durable SQLite path, single node |
| `CW_PACKET_CAPTURE_ENABLED` | `false` | Enable actual Scapy capture |
| `CW_PACKET_INTERFACES` | empty | Authorized wired/mirror interfaces |
| `CW_WIRELESS_INTERFACES` | empty | Separate monitor-mode interfaces |
| `CW_SSH_LOG_PATH` | empty | Linux auth-log adapter path |
| `CW_SSH_CURSOR_PATH` | `./data/campuswatch-ssh.cursor` | Durable inode/offset checkpoint for SSH auth-log replay |
| `CW_INTERNAL_CIDRS` | empty | Internal ranges for egress heuristics/actor classification |
| `CW_RESPONSE_ALLOWLIST_CIDRS` | empty | Protected ranges refused by block/unblock |
| `CW_SENSOR_QUEUE_CAPACITY` | `10000` | Fixed upper bound for pending events |
| `CW_NOTIFICATION_QUEUE_CAPACITY` | `1000` | Fixed upper bound for pending notifications |
| `CW_EVENT_RECEIPT_RETENTION_HOURS` | `192` | Replay protection exceeds the seven-day accepted event age |
| `CW_ALERT_WEBHOOK_URL` | empty | HTTPS operations/SIEM webhook |
| `CW_FIREWALL_ENABLED` | `false` | Permit interaction with supported adapter |
| `CW_FIREWALL_DRY_RUN` | `true` | Report plan but do not modify host firewall |
| `CW_BLOCK_MINUTES` | `10` | Temporary block lifetime, validated from 1 to 1,440 minutes |
| `CW_AUTO_BLOCK` | `false` | Automatic policy response (strict preconditions) |

### Windows 10/11 endpoint visibility (telemetry-only preview)

The `windows-agent/` folder contains a read-only Windows service source package for selected failed-logon and Microsoft Defender events. For each approved device, generate an independent sensor ID/token and configure both server maps before installation. Example mapping (replace the placeholder secret using your secret manager):

```text
CW_SENSOR_TOKENS_JSON={"win_finance_017":"<unique-32+-character-secret>"}
CW_SENSOR_SOURCE_TYPES_JSON={"win_finance_017":["endpoint-agent"]}
```

Follow [`windows-agent/README.md`](windows-agent/README.md) for the administrator-led preview installer, least-privilege service account, event-log permission requirements, and supported channels. An authenticated first heartbeat inserts the device into `endpoint_devices`; the operator-only `GET /api/devices` lists enrolled heartbeats and marks devices offline after three minutes. **Browser sign-in does not discover a PC**, and inventory does not establish that a device is uncompromised or fully protected. This is not full EDR: no endpoint isolation, remote commands, process/file/registry monitoring, or mobile/TV agents are included. The agent is unsigned and unvalidated on Windows; do not deploy beyond an explicitly authorized lab/pilot.

## API summary

- `GET /healthz` — minimal liveness only.
- `POST /api/auth/verify` — verify an operator bearer credential; returns the resolved `username`, `role`, and `permissions`. Throttled per client address.
- `POST /api/ws-ticket` — issue one-use short-lived socket ticket.
- `GET /api/health`, `/api/stats`, `/api/incidents`, `/api/incidents/{id}`, `/audit`, `/export` — operator-authenticated read operations. Incident reads include identity context and a conservative `mitre` object when the rule is mapped.
- `GET /api/suppressions`, `POST /api/suppressions`, `DELETE /api/suppressions/{id}` — list, create, and remove suppression rules (requires `suppress`; creation and removal are audited).
- `GET /api/identity`, `PUT /api/identity/{ip}`, `DELETE /api/identity/{ip}` — campus identity map (writes require `admin`).
- `POST /api/v1/events` — per-sensor authenticated normalized telemetry ingestion; `202` means queued in this process, not durably committed. Keep source-side replay data until the receipt endpoint reports completion.
- `GET /api/v1/events/{event_id}/receipt` — sensor-authenticated `processed`/`pending` status. Producers should retry pending events with the same ID after service recovery; incident side effects are event/rule-idempotent.
- `POST /api/v1/events/receipts` — authenticated batch receipt lookup for up to 100 event IDs, used by the Windows agent to limit polling round trips.
- `POST /api/v1/heartbeat` — authenticated endpoint-agent heartbeat under an explicit source-type policy; `GET /api/devices?limit=50&cursor=…` — operator-only, keyset-paginated heartbeat inventory (1–200 devices per page; follow `next_cursor`). The console renders only one bounded page at a time.
- `POST /api/incidents/{id}/acknowledge`, `/close` — require `triage` (`analyst` or above). `/block`, `/unblock` — require `respond` (`responder` or above); network block/unblock asks UI confirmation. A `viewer` gets 403.
- `WS /ws?ticket=...` — short-lived one-use ticket; payloads use `incident.created` and `incident.updated`.

API documentation is disabled by default to avoid exposing operational structure. Publish an organization-reviewed OpenAPI contract from CI if required.

## Test and validate

```bash
.venv/bin/pip install --require-hashes -r requirements-dev.lock
pytest -q
.venv/bin/ruff check app tests windows-agent
python -m compileall -q app tests windows-agent
```

The current suite is **86 tests**, all passing on Windows: contract/validation, pipeline and queue bounds, detector windows, database migrations (through schema v6), pagination/export, access control (roles, suppression, identity, throttle, end-to-end suppression), Windows-agent parsing and outbox recovery, UI regression checks, and SSH cursor portability. The same commands run in `.github/workflows/ci.yml`.

Before production pilot, add and run: platform-specific capture/ETW/unified-log acceptance tests; Npcap/libpcap permission tests; field mapping tests for chosen SIEM/EDR/firewall providers; TLS/mTLS and secret-rotation tests; test-VLAN nftables apply/expiry/rollback tests; packet drop/queue backpressure/load tests at the target throughput; alert delivery/retry/dead-letter tests; DB backup/restore and migrations; browser-based keyboard/screen-reader flows; and precision/recall testing on an authorized representative dataset.

## Known limits and honest claims

This delivery is a **single-node pilot candidate**: SQLite, one in-process bounded worker, standard HTTP ingestion, no multi-region control plane or clustered broker. It includes a limited Windows telemetry-agent source preview and heartbeat inventory, not complete endpoint coverage or managed response. It does not provide SSO/MFA or enterprise directory integration (roles are local token-based accounts), central policy distribution, guaranteed notification delivery, a SIEM rules pack, packet decryption, CVE/IOC threat intelligence, calibrated anomaly learning, multi-tenant isolation, or vendor-specific cloud/network controls. Those are future integration/acceptance work, not implied features. Do not advertise packet throughput, “zero false negatives,” response speed, security certification, “all enterprise systems,” full endpoint protection, or automatic containment until measured on the exact target configuration.

Suppression is not deletion: matching detections are still written to the audit trail, and removing a suppression restores alerts. The identity map is context only and never permits or blocks traffic. The ATT&CK field is a triage aid for the eight built-in rules, not a detection claim or a complete coverage map. Suppressions, identity entries, role changes, and responses all depend on the operator accounts being managed properly — a compromised admin token can tune the system, so token custody and rotation remain part of deployment security.

The operator UI separates Overview, Investigations, Response, Sensors & data, and Tuning & identity. Action controls mirror the signed-in role: a viewer sees disabled triage and response buttons, and the API rejects the same action independently. All counters and lists are derived from authenticated API results; empty states do not contain seeded incidents. Windows devices are listed only after a per-device configured agent sends a heartbeat; offline entries remain visible. This preview does not automatically discover browser/network users, deploy agents, manage mobile/TV endpoints, or issue remote endpoint commands. Any future action plane needs signed allow-listed actions, operator authorization, expiry, acknowledgements, and audit. Mobile and smart-TV integrations must use supported vendor/MDM management or authorized network telemetry rather than assuming a universal background agent.
