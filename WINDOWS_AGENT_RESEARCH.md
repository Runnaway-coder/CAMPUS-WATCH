# Windows 10/11 agent research notes

Research date: 2026-10-04. Scope: identify a least-privilege, read-only first telemetry surface for a Windows 10/11 endpoint agent. This is research, not proof that an agent has been deployed or tested on Windows.

## Authoritative source findings

1. Microsoft documents the Windows Event Log API family (`EvtQuery`, `EvtSubscribe`, `EvtRender`, bookmarks, and channel configuration) as the supported Win32 event-log technology. A native Windows service should use the Event Log API rather than periodically scraping localized Event Viewer text.
   - https://learn.microsoft.com/en-us/windows/win32/api/_wes/
   - Event-log channel access is configurable through channel security/Group Policy; access must be verified for the service identity and selected channels rather than assumed.
   - https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/set-event-log-security-locally-or-via-group-policy

2. Microsoft’s Windows 10 security-auditing reference says Event 4625 is logged for a failed logon on the computer where the attempt was made. The documented event includes `TargetUserName`, failure `Status`/`SubStatus`, `LogonType`, `WorkstationName`, `IpAddress`, and `IpPort`. The source address can be loopback (`127.0.0.1`/`::1`) or an IPv4-mapped IPv6 address; port 0 may occur for interactive logons. Attribution therefore must not treat every 4625 as a remote attacker or as safe for IP blocking.
   - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625

3. Microsoft documents Defender Antivirus events in `Microsoft-Windows-Windows Defender/Operational`. Event 1116 indicates malware/PUP detection; event 1121 indicates an Attack Surface Reduction rule firing in block mode; events 1150/1151 communicate Defender health/status. These are distinct observations and must be normalized with provider, channel, event ID, record ID, time, and a privacy-minimized evidence summary—not misrepresented as a complete Defender/EDR API.
   - https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus

## Implementation implications

- Start read-only: the current source preview allow-lists Windows Security 4625 and Defender Operational 1116/1121 only; collection depends on audit policy, Defender state, retention, and service-account permissions. It does not yet collect Defender health/status IDs 1150/1151.
- The current Python source uses fixed-argument `wevtutil.exe` XML polling (`shell=False`), bounded to a channel/event-ID allow-list and count, with record-ID cursors and replay-safe IDs; it does **not** use native `EvtSubscribe`/bookmark APIs. First startup deliberately starts at the current log tail, and event-log overwrite/clear while offline is not gap-proofed. A production agent should evaluate native Event Log subscriptions/bookmarks or Windows Event Forwarding for stronger continuity.
- Avoid collecting credentials, full command lines, arbitrary file contents, or unnecessary account/path data. Expose only fields required for triage and documented retention.
- This package contains Python service source and administrator-led PowerShell scripts, not a compiled executable or signed installer. Windows service install, `wevtutil` XPath behavior, channel ACLs, and field variants cannot be acceptance-tested on this Linux Sandbox; do not claim a production-ready signed Windows deployment.
- Endpoint response is a separate control-plane feature: per-device identity/revocation, signed allow-listed commands, TTL/nonce, operator authorization, acknowledgements, and audit. Do not add arbitrary shell execution. A Windows Defender scan request may be considered only after Windows integration tests; network isolation/kill-process actions require separate security/change-control review.

## Direct sources fetched

- Windows Event Log API overview: https://learn.microsoft.com/en-us/windows/win32/api/_wes/
- Event 4625: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625
- Defender Antivirus event reference: https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus
- Event-log security configuration: https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/set-event-log-security-locally-or-via-group-policy
