# CampusWatch — Independent Technical Review

**Review date:** 2026-10-04  
**Scope:** `CampusWatch_production_ready_v2.zip`, its FastAPI backend, dashboard HTML, detector modules, tests, deployment files, and the supplied Kimi conversation.  
**Changes made:** None. The review used a disposable extraction; the supplied archive was not modified.

## Executive verdict

CampusWatch is a **good, visually distinctive security-monitoring prototype** with a useful narrow workflow: generate or observe a signal, create an incident, persist it, show status, and optionally notify an operator. The rule code is separated enough to test independently, safe defaults are a genuine strength, and the demo path can be exercised locally.

It is **not ready to monitor or automatically protect a real campus network**. Several dashboard controls and live-update/stat displays do not match the backend API. More seriously, the distribution includes an operator token that is also hard-coded into the public dashboard, incident data can be read without authentication, and the WebSocket streams to unauthenticated clients. Some MAC firewall actions report success without executing anything, and ARP incident attribution can direct an automated block at the claimed/victim IP. Keep this as a controlled lab demo until the P0/P1 items below are fixed and verified.

A useful distinction for a presentation: **the demo simulator is real software creating synthetic events through the real API/database/incident path; it is not evidence that all seven threats are detected from live traffic.** The project’s README is more candid about that limitation than some of the dashboard’s marketing copy.

## What is genuinely good

- The seven detector classes are small, direct, and independently testable. The test suite covers threshold cases, allowlists, baseline persistence, retention, and some API behavior.
- Packet capture, firewall enforcement, and auto-block default to off; firewall dry-run defaults to on. This is the right posture for a security tool.
- SQLite WAL, indexed incident queries, a basic audit log, configurable retention, and a lab simulation endpoint give the MVP a coherent end-to-end backbone.
- The notifier adapters are separated from detection, and notification failures are isolated from the detection request path.
- The BT6-inspired dark/wine/gold visual identity is recognizable and appropriate for a security operations demo. Keep the distinctive art direction, but let incident comprehension—not decorative telemetry—win the hierarchy.

## What the implementation actually is

The submitted build is a compact **Python/FastAPI application with a single static HTML dashboard and SQLite**, not the larger React/PostgreSQL/Redis/Celery system described earlier in the conversation. That is a perfectly reasonable MVP architecture; it should simply be described accurately.

The code defines seven detection heuristics. Current live adapters are narrower: Scapy handles initial TCP SYN port-scan observations and ARP replies, while the SSH adapter tails authentication logs. DNS-tunnel, exfiltration, Wi-Fi deauthentication, and rogue-AP detectors are rule functions exercised by the simulator/normalized events; the archive does not provide full live data adapters for those vectors. A detector existing in source is not the same as a production sensor feeding it.

The app also does not establish that it can observe an entire campus network. A passive sensor needs a mirror/SPAN feed; actual enforcement usually needs inline gateway placement or a supported firewall/switch integration. Neither a passing unit suite nor a localhost simulation demonstrates real campus coverage, acceptable false-positive rates, or safe enforcement.

## Verification performed

I installed the dependencies declared in `requirements.txt` into a disposable virtual environment, then ran the project’s own tests and Python compilation:

- **Pytest:** `26 passed`.
- **Python compile check:** passed.
- **Local Uvicorn smoke test:** `/health` returned 200; `POST /api/simulate/port-scan` created a `PORT_SCAN / HIGH` incident; `GET /api/incidents` returned it; the existing `POST /api/incidents/{id}/close` route returned 200.
- **Dashboard/backend contract checks:** the four dashboard action URLs identified in the Kimi assessment returned **404** in the live smoke test.

This is a real **local API and simulator** test. It did **not** exercise a privileged network interface, real Scapy packet capture, live nftables/netsh rules, Wi-Fi monitor mode, external notifications, or public deployment. Do not present those as validated.

The Kimi assessment was partly right: the four dashboard action-route mismatches are real. The current archive’s own dependencies also reproduced **26/26** tests when installed as declared, rather than reproducing the reported dependency-related 24/26 result.

## Prioritized findings

### P0 — Rotate the shipped operator credential and remove secrets from the release

The ZIP contains a non-example `.env` with a non-empty `CW_OPER_TOKEN`. Its value matches the operator token preloaded into `app/dashboard.html`. The token is therefore exposed by both the archive and shipped client code. **Treat it as compromised: revoke/rotate it anywhere it was reused before sharing or deploying another build.** The literal value is intentionally not reproduced here.

The archive also includes SQLite database files (including WAL/SHM artifacts), demo databases, a bundled `.venv`, raw design/extraction files, and helper/scraping scripts. `.gitignore` does not protect a manually assembled ZIP. Create a clean staging directory from an explicit allowlist of release files; include `.env.example`, never `.env`, and no live/demo DBs or virtualenvs.

### P0 — Protect incident data and reject unauthorized WebSocket clients

`GET /api/incidents`, incident detail, audit, baseline, and stats routes do not call the operator authorization check. The WebSocket checks the supplied token only to set an `operator_clearance` field, then accepts and registers the client anyway; broadcasts contain incident data. Thus an unauthorized visitor can read operational telemetry, even when response controls are token-protected.

Before any public/tunneled deployment: require a configured credential in production mode (fail startup if absent), protect every sensitive read endpoint, and reject unauthorized WebSocket handshakes **before** accepting/registering the client. Keep `/health` public only if it is deliberately reduced to non-sensitive liveness information. Restrict CORS to the actual dashboard origin(s); wildcard origins plus credentials is not a safe default for an operator console.

### P1 — Repair the frontend/backend contract before a judge demo

Verified mismatches:

| Dashboard request/expectation | Backend actually provides | Effect |
|---|---|---|
| `POST /api/firewall/block` | `POST /api/incidents/{id}/block` | 404 |
| `POST /api/firewall/rate-limit` | `POST /api/incidents/{id}/rate-limit` | 404 |
| `POST /api/firewall/unblock` | `POST /api/incidents/{id}/unblock` | 404 |
| `POST /api/incidents/{id}/resolve` | `/close` and `/acknowledge` | 404 |
| `POST /simulate/{kind}` | `POST /api/simulate/{kind}` | 404 for the dashboard simulation button |
| Dashboard listens for `new_incident` / `incident_resolved` | Server broadcasts `incident` / `update` | WebSocket opens, but UI ignores incident/status messages |
| Dashboard reads `total_incidents`, `active_blocks`, `critical_incidents` | API returns `total`, `active`, `high`, `blocked` | Some displayed counts become zero or misleading |

Prefer fixing the dashboard to call the existing per-incident endpoints and consume the server’s real event/stat schema, rather than adding redundant global endpoints. Decide explicitly whether “resolve” means close or a separate state transition. Add one contract test per UI action and a browser-level smoke test that creates an incident, displays it live, opens its dossier, and exercises acknowledge/close in dry-run mode.

### P1 — Do not enable real auto-response until attribution and enforcement are correct

- ARP conflict detection stores the **claimed IP** as `Detection.source_ip`. `register_detection()` passes that field to `firewall.block()`. For spoofing, the claimed address can belong to the legitimate gateway/victim; blocking it can interrupt the party being impersonated. Separate `actor`, `claimed_subject`, `target`, and confidence/evidence in the event schema, and require human confirmation for ambiguous attribution.
- The MAC branches in `Firewall.block()`, `unblock()`, and `rate_limit()` construct command strings but do not execute a supported adapter. With enforcement enabled and dry-run disabled, some branches still return success. This can make the UI/audit claim containment that never happened.
- The IPv4 nftables set is configured as `ipv4_addr`, while the validator accepts IPv6. The rate-limit rule uses `ip saddr`, also IPv4-only.
- The rate-limit command uses a limited `accept` rule. Packets over the limit can fall through to the default-accept chain policy instead of being dropped/throttled. Its configured duration is reported but not installed as an expiry; the code itself notes rules persist until removed.
- Firewall initialization ignores individual command failures, so “initialized” does not prove that the ruleset is present.

Keep `CW_FIREWALL_ENABLED=false`, `CW_AUTO_BLOCK=false`, and dry-run on until the adapter accurately distinguishes **proposed, applied, failed, and expired** actions. Test the actual rules in an isolated network namespace/VM with explicit allowlists and recovery procedures, not on a production campus.

### P1 — Remove HTML injection paths in the dashboard

The dashboard builds table rows and incident dossiers using `innerHTML` templates containing incident fields such as `title`, `target`, `source_ip`, and `evidence`; those fields are not escaped. Some are derived from network observations. An attacker-controlled value reaching an incident can become script/markup in the operator’s browser. Render untrusted values with `textContent`/DOM nodes, use event delegation rather than interpolated `onclick` attributes, and add a malicious-string regression test.

### P2 — Improve detection truthfulness, capacity, and operational lifecycle

- Use “heuristics” in product claims. A one-event transfer-size check is not a full exfiltration-flow detector, DNS size/rate checks are simple indicators, and the current baseline records detections rather than general host traffic. Measure precision/recall and false positives on an authorized lab dataset before calling it production threat detection.
- Add actual source adapters for the four simulated-only rules or label them “simulation/normalized input only” everywhere in the UI.
- Detector maps and per-key cooldown state can grow with unique source addresses; add expiry/caps and adversarial-load tests. `sniff()` currently has no BPF filter, so it inspects every captured packet in Python. Add supported capture filters and measure throughput/CPU/memory.
- Sensor threads are daemonized but have no explicit stop/join lifecycle. Add shutdown coordination, startup readiness/error reporting, and tests for failed interface/log startup.
- SQLite and process-local detector/WebSocket state are appropriate for a single-process demo, not horizontally scaled workers. If usage warrants scale, first define a versioned event contract and separate domain rules from adapters; then consider PostgreSQL for shared durable state and a bounded queue/outbox for notifications. Do not add Redis/Celery merely to match a spec—the MVP has not yet demonstrated that it needs those services.
- Add API schema/contract, WebSocket, end-to-end, nftables adapter-mock, Windows adapter-mock, load, retention, and keyboard/mobile accessibility tests. The 26 passing tests are a useful unit baseline, not a complete production-validation claim.

## Recommended system shape

```text
Packet / auth-log / flow / Wi-Fi adapters
                 ↓
       Normalized, validated event
                 ↓
   Pure detector rules + deduplication
                 ↓
 Incident lifecycle + audit + persistence
        ↙                 ↘
Operator UI/API       Bounded notification outbox
        ↓
Policy-gated response adapter (dry-run by default)
```

Keep detection rules free of FastAPI/SQLite/firewall imports. Give each normalized event explicit source/actor, target, observation time, evidence, detector, and confidence. Make response policy a separate decision from detection; a detection should not inherently mean “block this source.” This is the architectural step that improves correctness and makes future sensors testable without building a large distributed stack prematurely.

## Suggested fix order

1. **Immediately:** rotate the exposed token; remove `.env`, databases, WAL/SHM files, and `.venv` from the release; do not expose the current console publicly.
2. **Before demo:** repair the simulation URL, action routes, WebSocket event names, and stats mapping; fix the frontend’s baked token/auth interaction; add contract tests.
3. **Before any live data:** fix incident rendering/XSS, protect reads and WebSockets, and fail closed when production auth is not configured.
4. **Before enforcement:** correct ARP attribution and implement/test real IPv4/IPv6/MAC adapters, limit semantics, expiration, initialization checks, and rollback.
5. **After a safe lab:** add missing source adapters, false-positive evaluation, load/retention tests, and only then decide whether a shared database/queue is warranted.

## Safe demo and PowerPoint/Canva workflow

Use a **local, isolated lab** with sensor and firewall disabled for the basic judge demo. The event is synthetic; it will still traverse the actual FastAPI route, incident registration, SQLite, and API read path.

```bash
# From the extracted CampusWatch folder; use a disposable database.
export CW_DATABASE=/tmp/campuswatch-demo.db
export CW_PRODUCTION=false
export CW_SENSOR_ENABLED=false
export CW_SSH_LOG_ENABLED=false
export CW_FIREWALL_ENABLED=false
export CW_FIREWALL_DRY_RUN=true
export CW_AUTO_BLOCK=false
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Until the UI simulator path is fixed, use the actual API route from another terminal:

```bash
curl -X POST http://127.0.0.1:8000/api/simulate/port-scan
curl http://127.0.0.1:8000/api/incidents?limit=5
```

That creates a synthetic `PORT_SCAN` incident through the running service; it does **not** scan another machine. Show the API/incident evidence on-screen, then show the dashboard’s broken buttons only after their contract bugs are patched. Never demonstrate real scanning or blocking against campus/third-party networks. A real packet-capture demonstration belongs in an isolated two-VM network with written authorization and packet-capture/firewall validation.

A clear seven-slide story for PowerPoint or Canva:

1. **Problem:** campus network signals can be missed; one claim, one diagram.
2. **Topology:** attacker VM → CampusWatch sensor/gateway → protected VM; distinguish mirror-port detection from inline enforcement.
3. **Workflow:** packet/log/normalized event → heuristic → incident → operator decision.
4. **Live demo:** run the synthetic port-scan API call and show the created incident plus stored evidence.
5. **Coverage truth table:** mark TCP/ARP/SSH as current live adapters; mark DNS/exfil/Wi-Fi/rogue-AP as simulation/normalized-only until adapters exist.
6. **Safety and limitations:** safe defaults, no campus deployment claim, no measured false-positive rate yet, no live Wi-Fi test.
7. **Roadmap:** UI/API contract repair → secure access → validated isolated enforcement → shadow-mode campus pilot.

Use the existing wine/gold/cream design language, but make every slide’s claim visibly distinguish **implemented**, **simulated**, and **future work**. That honesty will make the project more credible to judges than claiming autonomous campus defense today.
