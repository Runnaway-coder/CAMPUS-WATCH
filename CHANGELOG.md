# Changelog

All notable changes to CampusWatch Enterprise. Versioning follows semantic versioning for
the application surface (API, console, configuration); the SQLite schema has its own
`PRAGMA user_version` migration counter.

## [1.1.0] — 2026-10-22

### Added

- **Named operator accounts and RBAC.** `CW_USERS_JSON` maps usernames to individual tokens
  and one of four cumulative roles: `viewer`, `analyst`, `responder`, `admin`. The API
  resolves an `Identity` per request and returns `403` before any state change. The
  break-glass `CW_OPERATOR_TOKEN` remains an admin fallback.
- **Permission-scoped operations.** Triage (`acknowledge`, `close`), suppression, response
  (`block`, `unblock`), and identity administration are checked against the role. Audit
  entries record the authenticated username and role.
- **Sign-in throttling.** Failed operator verifications are counted per client address
  (`CW_AUTH_MAX_ATTEMPTS`, `CW_AUTH_WINDOW_SECONDS`) and locked out
  (`CW_AUTH_LOCKOUT_SECONDS`) with `Retry-After`. Comparison of tokens is constant-time.
- **Suppression rules.** Scope a rule to an entity (`source_ip`, `target`, `sensor_id`, or
  `actor_mac`), with an optional expiry (1 h / 8 h / 24 h / 7 d / none). Matching detections
  are audited and do not create incidents. New endpoints:
  `GET|POST /api/suppressions`, `DELETE /api/suppressions/{id}`.
- **Campus identity map.** Admin-maintained `IP → owner, asset, location` entries enrich
  incident list, detail, and export responses, and participate in console search. New
  endpoints: `GET /api/identity`, `PUT|DELETE /api/identity/{ip}`.
- **MITRE ATT&CK context.** Built-in detections carry a conservative tactic/technique
  mapping (`app/mitre.py`); upstream NDR/EDR rules are left unmapped.
- **Tuning & identity console view** with suppression and identity management, plus a
  "Suppress alerts like this" flow inside an investigation and role-gated action buttons.
- **Operator identity chip** in the header (`username · role`), and identity fields plus
  ATT&CK in the incident workspace.
- **Database schema v6** (`suppressions`, `asset_identity`), additive and transactional.
- **CI workflow** (`.github/workflows/ci.yml`): Ruff, byte-compile, pytest, and
  `node --check` on Python 3.12/3.13.
- **Project meta:** `SECURITY.md`, `LICENSE`, `CHANGELOG.md`, `.gitattributes`.
- **Presentation kit (`presentation/`):** accurate 14-slide event deck, Canva-ready script,
  live-demo runbook, controlled demo-traffic generator, and an updated NetDraw journey with
  tuning/roles/identity/ATT&CK.

### Fixed

- **Cross-platform test failure:** `tests/test_core.py` now reads fixture files with
  `encoding="utf-8"` instead of relying on the Windows ANSI code page.
- **SSH log tailer offset drift:** the adapter now reads in binary mode and tracks byte
  offsets exactly (`_read_bounded_line` returns bytes; assertions use file size). This fixes
  replay/skip behaviour when non-ASCII characters appear in auth-log lines.
- **Console refresh churn:** added an incident signature so unchanged pages are not
  re-rendered, preserving row focus and open dialogs. The open-incident detail is also
  guarded and refreshed only when its signature changes (or on an explicit force).
- **Session state on sign-out:** suppression/identity state, role, and tuning controls are
  reset; the suppress dialog is closed; the identity chip is hidden.

### Changed

- `/api/auth/verify` now returns `username`, `role`, and `permissions` in addition to success.
- `app/main.py` version banner is `1.1.0`; README, `.env.example`, and the production
  checklist document the new configuration.
- Test suite increased from 81 to **86 tests**, including five access-control tests
  (role separation, suppression, identity enrichment, end-to-end suppression, throttle).

## [1.0.0] — 2026-10-21

### Added

- Versioned `TelemetryEvent` contract and `POST /api/v1/events` ingestion with per-sensor
  authentication, replay receipts, and source-type enforcement.
- Bounded processing pipeline with three attempts, explicit overload responses, and
  per-sensor failure counters.
- Deterministic detectors: `PORT_SCAN`, `NETWORK_BRUTE_FORCE`, `AUTH_FAILURE`,
  `ARP_CONFLICT`, `DNS_ANOMALY`, `EGRESS_VOLUME`, `WIFI_DEAUTH`, `UNREGISTERED_AP`, plus
  upstream `security.alert` pass-through.
- SQLite persistence for incidents, audit history, event receipts, endpoint inventory, and
  pending firewall intents; schema-versioned additive migrations.
- Operator console (Overview, Investigations, Response, Sensors & data) with cursor
  pagination, filters, search, export, WebSocket updates, and accessible keyboard flows.
- Optional, policy-gated Linux nftables response adapter with dry-run default, allowlists,
  absolute expiry, and reconciliation.
- Webhook and SMTP notification adapters with bounded queues.
- Windows telemetry-agent source preview (failed-logon and Defender channels), local
  outbox/cursor, and heartbeat inventory.
- Scapy packet and Linux SSH auth-log adapters with bounded queues and cursor recovery.
- 81 tests at release.
