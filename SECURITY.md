# Security policy

## Supported versions

| Version | Status |
| --- | --- |
| 1.1.x | Current lab/pilot candidate — security fixes accepted |
| 1.0.x and earlier | Superseded; upgrade to 1.1.x |

CampusWatch is a **single-node lab/pilot build**, not a certified product. The
`PRODUCTION_READINESS.md` gate list still applies before any production deployment.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through **GitHub Security Advisories**
on this repository (*Security → Advisories → Report a vulnerability*). Do not open a public
issue for a security problem.

Include, where possible:

- affected version or commit;
- a description of the impact and the trust boundary crossed;
- reproduction steps or a minimal proof of concept;
- whether the issue requires a valid operator or sensor credential;
- any suggested remediation.

**Do not** include real student data, live credentials, production database copies, or
third-party systems in a report. Use synthetic values and a local instance.

## What to expect

- Acknowledgement of the report, normally within a few working days.
- A private channel for follow-up and a coordinated disclosure date.
- Credit in the advisory if you want it.

There is no bug bounty. This is a small project maintained around a lab build; fixes are
prioritized by impact and by whether they affect a documented deployment gate.

## Scope

In scope:

- authentication and authorization (operator roles, sensor credentials, WebSocket tickets);
- token handling, throttling, and audit attribution;
- injection, path traversal, SSRF, and unsafe deserialization in the API or console;
- request-size, queue, and resource exhaustion defects with a plausible impact;
- privilege escalation between roles (viewer → analyst → responder → admin);
- suppression or identity-map changes that bypass audit or authorization;
- firewall adapter defects that could block an address outside the configured allowlist.

Out of scope for this repository:

- findings that require a compromised host, stolen admin token, or physical access, unless
  the design makes the impact materially worse than documented;
- missing enterprise features already listed as gates (SSO/MFA, HA, signed installer, SBOM,
  hardened container images);
- reports against third-party services (GitHub, NetDraw, Canva, tunnel providers);
- volumetric denial of service against a lab instance;
- social engineering and physical testing.

## Security model (short version)

- **Sensor plane:** each sensor ID has its own bearer token and an explicit source-type
  mapping. Sensor credentials are rejected on operator endpoints. Event source type is
  assigned by the server from configuration, never trusted from the payload.
- **Operator plane:** named accounts come from `CW_USERS_JSON`; roles are cumulative and
  checked on the server before any state change. The break-glass `CW_OPERATOR_TOKEN` is an
  admin fallback. Failed sign-ins are throttled per client address and locked out.
- **Session handling:** the browser keeps the operator token in page memory only; WebSocket
  access uses a single-use, short-lived ticket rather than a token in the URL.
- **Data plane:** request bodies and batches are bounded, the event schema forbids unknown
  fields, and the queue is a fixed-capacity FIFO. SQLite commits use WAL + `synchronous=FULL`.
- **Action plane:** the nftables adapter is disabled by default, dry-run by default, requires
  an explicit allowlist and trusted sensor list, persists intent before acting, and never
  exposes a remote shell or arbitrary command channel.
- **Accountability:** triage, suppression, identity changes, and response actions write audit
  rows naming the authenticated user and role. Logs exclude query strings, authorization
  headers, and event payloads.

## Deployment hardening checklist

1. Run behind a TLS-terminating proxy; never expose Uvicorn directly.
2. Set `CW_PRODUCTION=true` and use independent 32+ character secrets for the operator
   token, every named account, and every sensor.
3. Keep `CW_FIREWALL_ENABLED=false`, `CW_AUTO_BLOCK=false`, and `CW_FIREWALL_DRY_RUN=true`
   until a separate enforcement review is signed off.
4. Restrict network reachability to approved operator and sensor ranges.
5. Back up the SQLite database, protect it at rest, and define retention/legal-hold policy.
6. Rotate tokens on staff changes; remove leavers from `CW_USERS_JSON` and restart.
7. Keep dependencies current; `requirements-*.lock` files are hash-pinned for installs.
8. Review the audit trail after any suppression or identity change.

## Known limitations relevant to security

- Local token-based RBAC only; there is no SSO, MFA, directory integration, or central
  policy distribution.
- Single node: no HA, no tested recovery-point objective, and an in-process queue that does
  not survive process failure (receipts and incidents do).
- The Windows agent is unsigned and validated only on the documented lab path.
- Detection rules are heuristics. They are not a control and do not guarantee coverage.
- Suppression reduces alert volume; it does not remove the underlying activity from the
  audit trail. A compromised admin account can tune the system — token custody matters.
