# CampusWatch rebuild — delivery notes

**Review date:** 2026-10-04  
**Current release:** 2026-10-22 — **v1.1.0** (named roles, suppression, campus identity, ATT&CK context)  
**Delivery status:** production-oriented **single-node pilot candidate**, not blanket enterprise production approval.

## Honest assessment

The supplied presentations describe the right product direction, but a slide deck is not evidence that a system is live, secure, or enterprise-ready. The previous implementation was demo-oriented and had concrete frontend/backend contract drift, weak operational boundaries, and response behavior that needed stronger attribution and safeguards. The package below is a separate, runnable rebuild of the concept; it does not overwrite the supplied ZIP or the read-only web reference.

This rebuild is materially more operational: it accepts normalized real telemetry, includes optional live sensor adapters, persists incidents and audit history, authenticates operators and sensors separately, bounds queues and request bodies, shows source/health state, and makes firewall enforcement explicitly opt-in. **It has not been validated on your campus network, supported on every target OS, load-tested to a target SLO, or authorized to change a real firewall.** Treat it as a controlled pilot candidate until the gates in `PRODUCTION_READINESS.md` are complete.

## What it does

- Normalizes supported network, identity/endpoint, wireless, SSH-auth-log, and upstream alert observations into a strict versioned event model.
- Applies transparent heuristic detectors for unique-port scans, confirmed auth failures, ARP conflicts, DNS indicators, egress volume, and security-alert events. Heuristic evidence is triage—not proof or a probability score.
- Persists incidents, status changes, audit history, authenticated sensor processing receipts, pending firewall intents and absolute block expirations in SQLite. Additive migrations are transactional and refuse unknown future/incompatible schemas; commits use WAL with `synchronous=FULL`. Version 4 adds audited Windows endpoint heartbeat inventory; version 5 adds the indexed incident status/ID ordering used by keyset pagination; **version 6 adds suppression rules and the campus identity map**.
- Serves an authenticated responsive, multi-view operator console (Overview, Investigations, Response, Sensors & data, **Tuning & identity**) with server-paginated triage and keyset-paginated endpoint inventory, current-page search/severity filters, evidence/audit history, export, status/network actions, health, heartbeat-derived Windows endpoint inventory, onboarding guidance, polling, and one-use-ticket WebSockets. Action controls are gated by the signed-in role; the API enforces the same permissions. It does not provide endpoint commands or prove endpoint protection.
- Includes a Windows 10/11 **telemetry-only agent source preview** for selected Security 4625 and Defender 1116/1121 events, authenticated heartbeats, a per-device SQLite outbox/cursor, and LocalService-oriented installer scripts. It is not signed, has not been tested on Windows, and is not a full EDR.
- Offers bounded best-effort webhook/email notifications and a narrowly scoped Linux `nftables` adapter. Live response and auto-block are **off by default**; packet heuristics never qualify for automatic blocking.

## Architecture

| Layer | Responsibilities | Main modules |
|---|---|---|
| Configuration / trust | Environment settings, startup validation, per-sensor credentials, trusted response-source policy | `app/config.py`, `app/security.py` |
| Adapters / event contract | Passive packet and SSH log observations; validated and size-bounded normalized events | `app/sensors.py`, `app/events.py` |
| Detection | Per-sensor/source-vantage bounded windows; O(1) egress totals; confidence, attribution, and response eligibility | `app/detection.py` |
| Processing | Fixed-capacity queue, explicit overload, three bounded attempts, per-sensor failure counters, replay cache | `app/pipeline.py` |
| Persistence | SQLite tables/indexes, transactional v5 migration, FULL-sync receipts/incidents, indexed incident/endpoint keyset paging, heartbeat inventory, action expiry, audit/cache | `app/database.py` |
| Application/API | Lifespan, authentication, API boundaries, WebSocket fan-out, notifications, retention and response | `app/main.py`, `app/middleware.py`, `app/notifiers.py`, `app/firewall.py` |
| Operator UI | Accessible responsive dashboard, memory-only token, text-safe rendering, empty/error states | `app/web/` |
| Windows endpoint source | Allow-listed Event Log normalization, strict HTTPS, per-device token, bounded SQLite outbox, receipt-aware replay, heartbeat | `windows-agent/` |

### Data flow

```text
Authorized passive sensor or enterprise producer
  -> HTTPS/reverse-proxy boundary + streamed request byte cap
  -> sensor identity and event-contract validation
  -> bounded in-process queue (overload is explicit; processing retries at most 3 times)
  -> detector and replay/idempotency guard
  -> SQLite incident + audit + processed receipt
  -> bounded WebSocket fan-out and best-effort notification queue
  -> operator review; optional separately approved firewall action

Windows endpoint (separately installed, telemetry-only preview)
  -> Windows Security / Defender event logs -> local SQLite outbox + cursor
  -> authenticated /api/v1/events -> authenticated batch receipt poll
  -> operator-only heartbeat inventory in Sensors & data
```

An ingest `202` means an event was **accepted into the local queue**, not fully processed. A producer should retain/retry accepted events until `POST /api/v1/events/receipts` reports `processed` (up to 100 IDs per request), or use the individual receipt route. The central HTTP queue itself is not durable across process failure; use a durable broker/outbox before relying on multi-node or server-outage guarantees. The Windows agent stores its events and event-record cursors together locally and deletes outbox rows only after processed receipts; source-log overwrite while offline can still lose uncollected records. The SSH file tailer checkpoints offsets only after the processed receipt commits, detects observed same-inode truncation with a new replay-ID generation, and uses stable IDs for replay after restart. Packet capture cannot pause the network; queue-overflow drops are counted, accepted events receive up to three processing attempts, and permanent per-sensor failures degrade health. Lost packet-derived events cannot be replayed.

## API and access boundaries

- `GET /healthz` — minimal liveness only.
- `GET /api/health`, `/api/stats`, `/api/incidents`, `/api/incidents/{id}`, `/api/incidents/{id}/audit`, `/api/incidents/export` — operator bearer credential required. Health returns `no-source` when none is configured and `degraded` when required Windows endpoint identities have no fresh heartbeat.
- `POST /api/incidents/{id}/acknowledge`, `/close`, `/block`, `/unblock` — operator bearer credential required; status transitions are validated and actions audited.
- `POST /api/ws-ticket` then `WS /ws?ticket=...` — operator authentication followed by a short-lived single-use ticket; active WebSocket clients and fan-out are bounded.
- `POST /api/v1/events` — per-sensor ID/token plus a mandatory explicit source-type allowlist required, strict event/schema validation, bounded request and batch, `202` plus accepted/rejected IDs.
- `GET /api/v1/events/{event_id}/receipt` — sensor-only receipt lookup; sensors cannot read operator incident APIs.
- `POST /api/v1/events/receipts` — sensor-only batch receipt lookup, up to 100 IDs.
- `POST /api/v1/heartbeat` — per-sensor authentication plus explicit `endpoint-agent` source policy; inserts/updates minimal Windows device inventory and audits first-seen or inventory changes.
- `GET /api/devices?limit=50&cursor=…` — operator-authenticated keyset-paginated endpoint inventory (maximum 200/page); devices older than three minutes are labeled offline and remain listed.
- `GET /api/incidents?limit=100&cursor=…&status=OPEN` — operator-authenticated keyset pages by stable incident ID, maximum 500/page, with filter-aware count/continuation headers; legacy offsets are rejected above 10,000.
- `GET /api/incidents/export` — safe cap of 500 records; response explicitly includes `total`, `truncated`, and a warning if more incidents exist. Use the cursor API for full retrieval.

See `README.md` for headers and request examples.

## Storage, performance, and scalability

- `incidents` stores rule/evidence, source and sensor identity, severity/confidence, response eligibility, operator state, and action history.
- `event_receipts` is keyed by `(sensor_id, event_id)`; a unique `(sensor_id, event_id, rule_id)` index makes incident replay idempotent. `endpoint_devices` stores per-sensor platform/hostname/OS/agent version and first/last authenticated heartbeat; no token is stored in this table. Its first-seen/sensor composite index supports bounded keyset pages without loading the full fleet into browser memory.
- `action_operation`, `action_actor`, and `action_expires_at` preserve the response contract. Persisted live blocks are checked/restored after startup or nftables state loss for only their remaining TTL; expired/disabled actions are not revived.
- `audit_log` records incident, operator, and notification actions.
- Aggregate dashboard metrics use a 2-second in-process cache invalidated by incident writes; Windows source-health aggregates use a 30-second cache invalidated by heartbeats; the browser debounces incident-burst refreshes. Sensitive API results are not cached in the browser.
- Request bytes, event batches, packet/event queues, detector keys and events, notification queue, incident pages, and concurrent WebSockets are bounded. Queue pressure is visible/rejected instead of growing memory without limit.
- Current SQLite, queue, cache, and WebSocket state are **single-process/single-node**. Before adding workers or sustained high-volume intake, move replay and incident writes to transactional PostgreSQL/outbox storage and a durable partitioned broker; then benchmark measured peak and burst rates. No throughput SLO is claimed.

## Root-cause fixes from the reviewed prototype

1. **UI/API drift:** dashboard action paths and some summary bindings did not match the backend contract. The rebuilt UI uses one set of implemented routes, and tests exercise operator and sensor request paths.
2. **Demo and live behavior were conflated:** synthetic buttons/status copy could be mistaken for real telemetry. This build removes simulator endpoints and labels the login experience neutrally; health reports no-source and configured Windows agent offline states rather than claiming healthy coverage when none is observed.
3. **Weak authorization boundaries:** default/demo credential behavior and shared-credential risk were replaced with required independent operator and per-sensor secrets, mandatory per-sensor source-type maps even when auto-block is disabled, one-use WebSocket tickets, and route-level authorization.
4. **Unbounded/fragile request and async work:** chunked-body request caps, bounded queues/workers/fan-out, bounded processing retries, validated safe local sensor IDs, client timeouts, session-generation checks, deduplicated incident writes, receipts, atomic schema changes and guaranteed cleanup continuation after a pipeline drain timeout close the reviewed paths.
5. **Unsafe response attribution:** auth windows are isolated per sensor/source; auto-block requires source maps for every configured sensor and identity provenance is server-bound. Only `identity`/`identity-agent` sources may become response-eligible; Windows `endpoint`/`endpoint-agent` telemetry cannot become auto-block-eligible even if its sensor ID is mistakenly added to the trusted response list. Network heuristics, ARP claims, ambiguous/private addresses, untrusted sensors or missing allowlists cannot initiate automatic live blocks.
6. **Final independent-review fixes:** all detector windows/cooldowns are scoped by source vantage; only `identity`/`identity-agent` events can become auto-response eligible, and endpoint-auth events remain ineligible even when a sensor ID is misconfigured as trusted; local OS/interface IDs are validated or safely normalized and source-adapter normalization failures are visible; concurrent block/unblock intent writes and effects are serialized under the same action lock. Permanent pipeline failures are counted per sensor and degrade local health; SSH copy-truncate is detected and event IDs receive a new generation; populated nft sets parse across restart and repeated blocks atomically refresh the live set-element timeout. `CW_BLOCK_MINUTES` is bounded to 1–1,440, every live timeout is derived from the persisted absolute expiry, and reconciliation re-reads the maximum active expiry per IP under lock. Legacy pending block intents missing an expiry receive one durably before the firewall side effect. A successful operator unblock is an audited IP-wide override that stages all active/pending block intents for that address; a newer block supersedes stale pending unblocks. Firewall intents persist absolute expirations before side effects; active blocks are restored after runtime state loss using only the remaining TTL, and SQLite uses FULL synchronous commits. Pipeline shutdown timeout no longer skips later cleanup. SMTP implicit TLS and STARTTLS use a CA-verifying hostname-checking context. The Windows agent rejects HTTP redirects to prevent bearer-token forwarding or HTTPS downgrade, propagates reader-thread BaseException failures as query errors, and checkpoints only the contiguous normalized event prefix before a rejected record.

## Verification performed

- **86 tests passed** on the hash-locked development dependency set, including schema v5→v6 migration, bounded incident and endpoint keyset pagination, filter-aware totals, explicit export truncation, heartbeat authentication, fail-closed sensor source policy, truthful no-source/offline health, Windows auth-attribution safeguards, bounded streaming Event Log output and child cleanup, reader-thread BaseException propagation, redirect credential containment, rejected-record cursor hold/prefix checkpoint, BaseException/interrupted-join quarantine, kill-worker timeout, event/thread setup and reader-start failure, interrupted liveness/pipe finalization, durable local outbox/cursor restart, capacity rollback, HTTPS config policy, shell-free queries, and batch receipt retention until processing.
- **v1.1.0 additions (5 tests):** role separation and 403 enforcement; viewer/analyst/responder permission boundaries; suppression creation, short-circuiting, and audit; identity-enrichment on list/detail plus ATT&CK mapping; and sign-in throttle/lockout behaviour.
- A live smoke test on Windows verified: analyst login (`amir · analyst`), role-gated action buttons, suppression created from the incident workspace (`PORT_SCAN · source_ip=10.20.1.7`, 24 h, author `amir`), suppression listed in Tuning & identity, admin identity mapping added (`10.20.1.7 → Nadia R. / FIN-WS-021 / Hostel C port 4`), and the enriched identity + ATT&CK fields rendered in the workspace.
- Ruff lint, Python compilation (including Windows agent source), JavaScript syntax check, Python dependency consistency, and a hash-enforced development-lock install passed.
- `pip-audit -r requirements-prod.lock` reported **no known vulnerabilities** on 2026-10-04. That is a point-in-time advisory check, not a certification.
- Desktop and mobile login views were visually rendered. The animation is original local SVG/CSS and respects reduced-motion settings.
- Desktop empty-state Overview and Sensors & data views were visually checked in the Sandbox browser, including the new heartbeat inventory empty state; the module tabs (now five, including Tuning & identity) passed a DOM smoke test. Mobile visual acceptance remains a pilot gate.
- The sandbox did not have Docker, `nft`, or an authorized Windows host. Therefore no container build, privileged packet capture, real firewall command, populated live nftables restart, campus traffic, SMTP/webhook delivery, or Windows service/event-log access was exercised. The Windows parser/API/outbox behavior and static PowerShell source were reviewed/tested on Linux only; Windows service installation, effective LocalService ACLs, `wevtutil` pipe-close behavior, Defender field variants, token revocation/rotation and restart recovery require a dedicated Windows pilot. Stuck child/reader conditions are bounded and quarantine the Windows source, but this has not been validated against native Windows handles. Firewall recovery was tested with mocks, not with a real kernel ruleset; copy-truncate detection is tested at the tailer level, but a production logrotate policy should prefer rename/create rotation and test its actual OS timing.

## Before calling it production-ready for your organization

Use the security owner and network change process. Identify the exact OSes, sensor placement, authorized network segments, retention/privacy policy, identity provider, event rate/SLO, backups/DR, notification provider, and firewall vendor. Validate sensor coverage/packet loss and detector precision/recall using authorized data. Do not expose Uvicorn directly: the application does not itself reject cleartext operator/API traffic, so a correctly trusted TLS-terminating proxy, network restriction, and HTTPS enforcement are hard deployment gates. Per-device sensor tokens are static environment configuration with no dynamic revocation, expiry, attestation, or device binding; rotation/removal requires secure configuration change and service restart. Packet-derived events dropped before queue acceptance or permanently failed after bounded retries cannot be recovered; monitor per-sensor `events_dropped` and `events_failed`, and prefer durable upstream flow/security event sources when complete evidence is required. **HTTP acceptance remains in-process (not durable), and alert delivery remains best-effort**; add a durable broker and transactional notification outbox before claiming complete ingestion or dependable alerts. Also add enterprise SSO/MFA and directory integration (local token-based RBAC is present but is not an identity provider), central audit, rate limiting at the proxy, production certificates, tested backup/restore, and vendor-specific integrations if required. Run response in a disposable isolated network with recovery access; do not turn on auto-block in a real network from this package alone.

The precise acceptance plan and owner decisions are in `PRODUCTION_READINESS.md`.
