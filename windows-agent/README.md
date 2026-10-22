# CampusWatch Windows endpoint agent (telemetry-only preview)

**Purpose:** Read a narrowly selected set of local Windows security events and Defender detections, submit them over verified HTTPS, retain them locally until the server confirms processing, and heartbeat a minimal device inventory record to CampusWatch.

This is an **agent source package**, not a signed binary or a claim of full EDR protection. It does not execute remote commands, isolate devices, kill processes, edit files/registry, or change Windows Firewall. The CampusWatch response center remains limited to the server-side network firewall adapter.

## What is collected

| Channel | Event IDs | Normalized behavior |
| --- | --- | --- |
| `Security` | 4625 | Failed logons as `endpoint.auth.failure`. A valid non-loopback source address is preserved. If Windows supplies no usable remote address, the account and hostname may support threshold detection, but the incident stays unattributed. Neither `endpoint` nor `endpoint-agent` events can become automatic firewall-block candidates, even if a sensor ID is mistakenly added to the trusted response list. |
| `Microsoft-Windows-Windows Defender/Operational` | 1116, 1121 | Defender detection / blocked-action evidence as `security.alert`, with normalized rule ID, severity, hostname, and a bounded threat name. File paths and command lines are not transmitted. |

The agent does not backfill pre-install history on first startup; it begins at the current event-log tail. It polls every 30 seconds by default. Event IDs are stable across retry/restart within a log generation; a detected record-ID reset advances a generation so identifiers cannot collide.

A successful API `202` is **not** treated as a durable processing acknowledgment. Event payloads and event-log cursors are committed together to a local SQLite WAL/FULL-sync outbox. The agent retains and retries an event until its authenticated server receipt reports `processed`. The outbox is bounded (5,000 events by default); at capacity, collection pauses instead of discarding queued events. If the local event log overwrites records while this agent is paused/offline, Windows may remove evidence before it can be read; this preview does not provide event-log gap proofs or a Windows Event Forwarding fallback.

## Server provisioning — one identity per device

1. Generate a different random 32+ character token for **each** Windows device, and give each one a distinct sensor ID. Never use one fleet-wide bearer secret.
2. Add the sensor ID/token pair and source-type policy to the server’s protected environment configuration, for example:

   ```text
   CW_SENSOR_TOKENS_JSON={"win-finance-017":"<unique-secret-from-secret-manager>"}
   CW_SENSOR_SOURCE_TYPES_JSON={"win-finance-017":["endpoint-agent"]}
   ```

   Keep the token in the organization’s secret manager during provisioning. Do not send it in chat, commit it, or put it into the browser dashboard. Restart the CampusWatch service after changing environment configuration. Do **not** add the agent ID to `CW_TRUSTED_RESPONSE_SENSOR_IDS` or enable auto-block merely to see endpoint data.
   This preview has no online enrollment, token expiry/revocation endpoint, hardware/device binding, or attestation. Revoke a leaked token by removing its source/token mapping from protected server configuration and restarting the service, then securely re-provision the affected device. This operational procedure is not an adequate fleet-management lifecycle; complete Gate 3 before broad deployment.
3. Deploy only to an approved, managed Windows 10/11 host over a trusted network. Configure the agent with that host’s unique ID/token and the approved CampusWatch HTTPS origin.
4. After the first authenticated heartbeat, the device appears in the operator console under **Sensors & data → Managed Windows devices**. Online is a server-side heartbeat seen within three minutes; an older check-in is shown offline. Devices remain listed after going offline. This list is based on authenticated agent heartbeats, **not** browser logins, network-wide device discovery, or proof of protection.

## Windows installation (administrator-led preview)

Requirements: 64-bit CPython 3.12, Windows Python Launcher (`py.exe`), elevated PowerShell, and outbound HTTPS to the approved CampusWatch host. Extract this folder and run `install.ps1`. The first run creates `%ProgramData%\CampusWatch\agent.json` and intentionally stops; edit that file with the unique sensor ID/token and server URL using an approved secret-handling process, then rerun the installer.

The installer uses a hash-locked `pywin32==312` wheel, registers an automatic-start Windows Service as **NT AUTHORITY\LOCAL SERVICE** (not LocalSystem), replaces existing ProgramData ACLs with a verified allowlist for SYSTEM/Administrators/LocalService, keeps the token-bearing config read-only to LocalService, restricts mutable state/logs to LocalService, and configures service restart recovery. The PowerShell ACL logic has not been exercised on Windows in this sandbox and must be validated on a controlled Windows CI/pilot host. `uninstall.ps1` removes the service/binaries but **preserves** `%ProgramData%\CampusWatch` (configuration, outbox, cursors and logs) for explicit retention handling.

### Security log permission prerequisite

The service does not alter event-log permissions. LocalService may not be authorized to read the `Security` channel under your organization’s current policy; provision the required **Read-only** grant through approved Group Policy to the `LOCAL SERVICE` SID (`S-1-5-19`) and preserve the existing channel SDDL. Do not grant Write or Clear. Microsoft documents the channel-specific rights (Read=1, Write=2, Clear=4) and Group Policy configuration in [Set event log security locally or via Group Policy](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/set-event-log-security-locally-or-via-group-policy). Test effective access on a pilot host first. If Security access is denied, Defender heartbeat/collection may still work; check `%ProgramData%\CampusWatch\state\agent.log` and Windows service status.

## Data flow and operational behavior

```text
Windows Event Log
    -> fixed, shell-free wevtutil query (bounded count/streaming stdout; child and reader cleanup are bounded; an unreaped/stalled source is quarantined rather than spawning repeated reader threads)
    -> strict event allow-list + stable event ID
    -> local SQLite transaction (outbox row + channel cursor)
    -> authenticated /api/v1/events POST
    -> authenticated receipt polling
    -> delete local row only after status=processed

Windows Service -> authenticated /api/v1/heartbeat -> SQLite endpoint_devices -> operator-only GET /api/devices -> console fleet panel
```

TLS certificate and hostname verification are always on. For an organization-owned private CA, set `ca_bundle` to its approved PEM bundle; there is no “disable TLS verification” option. HTTP is accepted only for loopback development. The sensor secret is never included in logs or command-line arguments. Hostname, OS/build string, agent version, failed-logon source address when available, bounded account name, event IDs, and Defender threat name can be sensitive operational/security data; apply access, retention, encryption, and privacy controls before a pilot.

## Preview limitations / release gates

- Implemented source and Linux-side parser/outbox/API tests do not substitute for a Windows 10/11 test. This sandbox has no authorized Windows host, so service install, LocalService permissions, exact wevtutil XPath behavior, Defender field variants, restart recovery, and network/TLS behavior remain **unverified on Windows**.
- This package is not code-signed and is not an enterprise-distributed installer. Before broad deployment: build/review on a controlled Windows CI runner, scan dependencies, sign the service/package, publish a verified SBOM/checksum, verify upgrade/rollback and least-privilege ACLs, and complete the acceptance gates in `PRODUCTION_READINESS.md`.
- Selected Windows events only: no process tree, file/registry changes, PowerShell script-block logging, Sysmon, network connections, USB/device control, vulnerability inventory, or MDM enrollment.
- No remote endpoint response, command channel, endpoint quarantine, tamper protection, or policy enforcement. The web UI does not claim otherwise.
- Endpoint inventory currently has no operator decommission/delete workflow or endpoint-specific retention setting. Offline entries persist until an explicitly reviewed database-retention/decommission procedure is implemented.
- A heartbeat means the configured sensor token could reach the server; it does not prove the host is healthy, fully monitored, uncompromised, or protected against all threats.
