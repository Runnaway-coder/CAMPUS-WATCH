# Production Readiness and Enterprise Pilot Plan

## Executive call

The code is now structured as an **enterprise-neutral telemetry hub with explicit adapters**, not as an all-platform turnkey agent. That is the correct architecture for interoperability: standard event contracts and source-specific agents/integrations. The included local sensors are not portable evidence of coverage on every OS or network. A real system needs an approved deployment target, sensor inventory and enterprise integration choices. Those are external decisions/access, not assumptions to invent.

## v1.1.0 update (2026-10-22)

Implemented since the previous readiness review:

- **Named accounts and roles** (`viewer`, `analyst`, `responder`, `admin`) enforced server-side, with the break-glass token retained as an admin fallback.
- **Audit attribution** now records the authenticated username and role for triage, suppression, identity, and response changes.
- **Suppression rules** scoped to a rule + entity with optional expiry; matching detections are audited rather than raised.
- **Campus identity map** (IP → owner, asset, location) maintained by admins and applied to incident list/detail/export.
- **ATT&CK context** for the eight built-in rules; upstream rules keep their own taxonomy.
- **Sign-in throttling** and constant-time token comparison.
- **CI** (lint, byte-compile, pytest, JS syntax) and a **86-test** suite on Windows.

Still required before a production pilot (unchanged): SSO/MFA and directory integration, signed installer and secure update path, HTTPS deployment with real certificates, PostgreSQL plus a durable broker, load/recovery/restore testing, central audit shipping, privacy sign-off, and SOC runbooks. Local token RBAC is **not** a substitute for the identity-provider controls in Gate 3.

## Supported vs. not yet supported

| Area | Present in this build | Requires additional work/validation |
|---|---|---|
| Linux packet capture | Scapy adapter using libpcap and configured interfaces | Target kernel/driver, SPAN, VLAN, packet loss, privilege model |
| Windows/macOS packets | May use Scapy when compatible Npcap/BPF adapter is installed | Verified platform-specific service/permissions/interface tests |
| Linux SSH auth logs | Configured rotating-file tailer, atomic inode/offset/generation cursor, processed-receipt retry, observed same-inode truncation detection | Distribution-specific path/journald adapter; target logrotate policy should prefer rename/create; test cursor ownership, rotation timing, restart and retention |
| Windows endpoint events | Source-only preview agent for Security 4625 and Defender 1116/1121, durable local outbox/cursor, sensor-authenticated heartbeat, operator-visible inventory | Windows 10/11 service/ACL/Event Log acceptance, signed packaging, event-log gap handling and secure upgrades; no endpoint response |
| macOS endpoint events | Normalized ingestion contract | Unified Logging agent and platform-specific validation |
| SIEM/NDR/EDR/firewall events | Generic `security.alert` and canonical v1 ingestion | Vendor connector, field mappings, retry/backfill, end-to-end test |
| Wi-Fi monitoring | Scapy 802.11 decoders | Dedicated compatible monitor-mode radio, regulatory constraints, driver test |
| Operator UI / audit | Protected UI, named local accounts with four roles, audited triage/suppression/identity/response actions, SQLite-backed single-node records, tuning and identity views | SSO/MFA, enterprise directory integration, central audit shipping, browser/accessibility acceptance |
| Response | Linux nftables block/unblock, disabled/dry-run by default; persisted `PENDING` intent with absolute expiry, FULL-sync SQLite commits, restart/runtime-state-loss rehydration using remaining TTL; idempotent set membership checks | Real kernel ruleset/reboot/expiry/rollback and power-loss tests; firewall vendor APIs; Windows/macOS; routing/NAT review |
| High availability | Bounded local queue; restartable single node | HA database, durable broker/outbox, clustering, failover, DR tests |

“Enterprise-agnostic” is a product aim, not a binary protocol capability. Each OS family and vendor integration needs its own supported adapter and test matrix. Browser UI usability across modern evergreen browsers is intended but should be checked on target browser/accessibility policies.

## Mandatory rollout sequence

### Gate 0 — security owner approval

Obtain written authorization for every monitored segment, endpoint, packet capture, log source, and eventual response action. Define data classifications, PII minimization, retention, user notice, change windows, third-party/cloud restrictions, and incident response ownership. Do not route traffic to CampusWatch from an enterprise LAN before this gate.

### Gate 1 — architecture choices

Select: operating systems and sensor placement; switch mirror/TAP or endpoint source; initial upstream provider (SIEM/EDR/NDR/firewall); TLS ingress model; expected peak events/second and retention; authentication source (local operator credential vs. enterprise SSO proxy); backup target; and pilot network. Confirm whether the central service will stay single-node or must meet HA requirements now.

### Gate 2 — sensor-only validation

Run with response disabled. Test packet visibility via controlled known benign traffic; compare observed counters with switch/endpoint source counts; measure per-sensor dropped and permanently failed event counters, CPU, resident memory, queue depth, process restarts and clock skew at expected peak. Packet-capture queue drops and events that still fail after three bounded processing attempts are visible but not replayable; use a durable upstream flow/event source when complete evidence is a requirement. Verify SSH cursor recovery through queue pressure, restart, rename/create and copy-truncate log rotation at the selected polling interval. For the Windows source preview, validate service installation/removal, LocalService ACLs, approved Security channel read-only access, Defender channel/event field variants, HTTPS/token rotation, local outbox/cursor recovery, event-log clear/overwrite/gap handling, heartbeat online/offline transitions, and upgrade/rollback on each approved Windows 10/11 build and architecture. The current source has only Linux-side parser/API tests, not this Windows acceptance. Validate each normalized field and source identity. Train detections and assess precision/recall/false-positive impact using authorized representative data. Keep synthetic and live evidence separate in records.

### Gate 3 — operator/access acceptance

Integrate approved IdP/SSO/MFA and directory-driven role assignment (local token-based RBAC is included but is not an IdP), or a reverse-proxy identity assertion with equivalent controls. **Do not expose Uvicorn directly:** this application does not itself reject cleartext operator/API requests. Configure a trusted TLS-terminating proxy, prevent direct app-port access, and add a tested HTTPS enforcement policy before deployment. Validate least privilege, session rotation, operator recovery, TLS certificates, access logging, XSS/CSRF protection, WebSocket auth, rate limiting, key rotation, backup restore, audit delivery, endpoint inventory access, device decommissioning, and endpoint-specific retention controls. Sensor credentials are static environment configuration with no dynamic revocation, expiry, device binding, or attestation; establish managed enrollment, rotation/revocation, and decommissioning before fleet use. The current bearer secret is a bootstrap mechanism, not a substitute for enterprise identity management.

### Gate 4 — notification/reliability

Test real webhook/SMTP delivery including timeout, DNS/TLS failure, rate limiting, duplicate delivery, recipient validation, and channel recovery. SMTP SSL/STARTTLS now use the platform CA store with hostname verification. The current implementation attempts a send but has no durable outbox/retry/dead-letter guarantee; the UI must not imply acknowledged delivery where provider results are unavailable. Add durable outbox and retry semantics before relying on alerts as the sole operational signal.

### Gate 5 — isolated enforcement lab

Only when the pilot is an authorized inline Linux gateway: set explicit allowlisted management, DNS/DHCP, identity, routing, and recovery endpoints; validate nftables table/sets/chains including populated nested elements, IPv4 and IPv6 direction, collision handling, exact block expiry, repeated same-IP block timeout refresh, latest-expiry preservation across active/pending incidents, IP-wide operator unblock and recovery after failure, unblock idempotency, pending-action reconciliation, rehydration after an external ruleset flush/reboot, FULL-sync storage behavior, logs/audit, SSH recovery, and rollback on a disposable test VLAN. Dry-run first. Confirm pass/fail results and obtain a separate change approval before any narrowly scoped pilot action. Never test against a campus/production segment without that process.

### Gate 6 — controlled pilot

Start with one non-critical segment and named operators, define an observation period, success metrics, rollback trigger, on-call runbook, escalation, change ticket, and review meeting. Automatic blocking remains off until a separate confidence/policy decision. Document platform/firmware/version combinations as supported only after tests pass.

## Operational SLO and load test definition

Before selecting a queue/database architecture, define target events/sec, bursts, storage growth, concurrent operators, incident volume, outage recovery point/objective, alert delivery target, and acceptable drops. Run tests against the chosen deployment and publish measured results with hardware and configuration. For every overload case, prove bounded memory; explicit 503/drop/permanent-failure metrics; replay-safe retry; measured packet-sensor loss; detector recovery; and no false “live” indication after a sensor dies. The bounded HTTP queue is in-process, not durable across process failure. The authenticated receipt endpoint confirms processing completion; source agents must retain and replay events whose receipts are still `pending` after a restart. The local SSH tailer checkpoints accepted log lines only after the corresponding processed receipt commits; packet-derived events dropped before acceptance or after permanent failure cannot be replayed. FULL-sync SQLite favors commit durability over write latency; benchmark it on target storage and move to a durable broker/PostgreSQL when required. This is not a substitute for a durable broker/outbox.

## Architecture evolution path

1. Extend the included event/schema v6 migration discipline and publish contract tests/SDK samples.
2. Add source adapters as independently deployable least-privilege agents, not by broadening the dashboard process's privileges.
3. Move incident delivery to a transactional outbox; choose PostgreSQL and durable broker only after concurrency/HA needs are agreed.
4. Introduce tenant/org boundaries and RBAC before multi-organization hosting.
5. Add a tested adapter interface per gateway/endpoint provider and conformance suite.
6. Extend the included schema-versioned additive migration discipline; add backup/restore tests, SLO dashboards, metrics, structured audit shipping, and incident runbooks.
7. Build rules and tuning per data source; validate against a representative labeled dataset.

## Mandatory operator decisions (not inferred)

- Which organization, pilot network, legal authorization, and data retention rules?
- Which endpoint platforms and exact OS versions, switch vendors, firewalls, SIEM/EDR sources?
- Is observation-only sufficient initially, or is a separately approved enforcement pilot intended?
- What traffic/host fields may be retained, where, for how long, and who may read them?
- Which corporate identity provider and alert channels are allowed?
- What are event-rate, availability, latency, backup, and DR requirements?

Until those are answered and Gates 0–5 pass, this should be called a **production-oriented implementation / controlled pilot candidate**, not “production-ready for any enterprise computer.”


## Final source-review hardening (2026-10-04)

The release candidate validates node IDs and generates schema-safe local capture IDs (including native interface paths); normalization failures are visible. Detector windows and cooldowns are isolated by sensor/source vantage rather than implicitly correlating unrelated feeds. Operator intent writes, nftables side effects and recovery are serialized under one lock. Shutdown attempts a bounded drain and continues resource cleanup if the pipeline does not finish. Regression tests cover these paths.

This remains a **single-node controlled-pilot candidate**, not a production approval. HTTP `202` is still in-process acceptance (not durable before processing), and notification delivery is still best-effort with no durable outbox/retry/dead-letter. Do not promise complete ingestion or dependable alert delivery until those are implemented and validated. No real kernel/nftables reboot, campus traffic, cross-platform agent, target-load, SMTP/webhook, backup/restore, or power-loss exercise was performed in this sandbox; complete Gates 0–5 with the organization’s authorized environment.

## Windows telemetry preview and endpoint response boundary

The `windows-agent/` folder contains a read-only source preview for selected Windows 10/11 Security and Defender event IDs. The server persists an authenticated heartbeat and exposes devices in the operator inventory after per-device sensor credentials and source-type policy are provisioned. It is not an automatic device discovery system, signed enterprise installer, full EDR, or proof of protection. Until the Windows gates below pass, do not claim a supported Windows deployment or fleet coverage. Before expanding that preview or adding remote response, pass a separate acceptance gate:

1. Build/test on controlled Windows CI, sign the service and package, publish an SBOM/checksum, use secure update/rollback, verify least-privilege ACLs and recovery/uninstall, and complete Windows Defender/Event Log field tests.
2. Replace static per-device environment provisioning with approved enrollment/revocation and rotation workflows before fleet-wide rollout; maintain heartbeat provenance, inventory decommissioning and privacy/retention controls. Never reuse one sensor token across a fleet.
3. Keep endpoint commands absent until a separate control plane is designed. Any future commands must be typed/allow-listed (no arbitrary shell), require operator identity/RBAC, explicit authorization, command expiry/nonce/signature, idempotency, device acknowledgement and immutable audit; test offline, duplicate, expired, revoked, partial-failure and rollback paths before adding quarantine/isolation.
4. Treat mobile and smart-TV platforms separately: use supported MDM/EMM/vendor-management integrations or authorized network telemetry where background agents or security APIs are restricted. Do not promise universal coverage from one desktop binary.
5. Run platform-specific security review, privacy/legal review, controlled malware-free acceptance tests, load/recovery tests and independent operator-action approval before deployment.

The current dashboard's **Managed Windows devices** panel lists authenticated heartbeats only; this is visibility, not full protection. There is no website sign-in-based device discovery or endpoint command queue. Current response remains limited to the explicitly configured Linux `nftables` adapter.
