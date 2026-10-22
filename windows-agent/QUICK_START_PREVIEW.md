# CampusWatch agent — quick-start for a lab PC

## What gets installed?

The agent runs quietly as the Windows service **CampusWatchAgent**. It reads a small allow-list of Windows security events and sends them to your organization's CampusWatch site over HTTPS. Incidents appear in the **web console**; the agent does **not** show a local popup or block attacks. Its local log is `%ProgramData%\CampusWatch\state\agent.log`.

## Before the PC install — IT does this once per device

1. Provide a stable, organization-approved **HTTPS** CampusWatch URL. Do not use `127.0.0.1`, an HTTP address, or a temporary tunnel for a real organization rollout.
2. Create a different sensor ID and random sensor secret for **each** PC. Register each ID/secret and the `endpoint-agent` source type in the server's protected configuration, then restart the server. Never reuse one fleet-wide sensor token.
3. Ensure the HTTPS certificate is trusted by the PC.
4. Grant `NT AUTHORITY\LOCAL SERVICE` **read-only** access to the Windows Security event channel through approved Group Policy. Do not grant Write or Clear. The agent installer does not change this permission.
5. Give the PC's administrator its unique sensor ID and secret through your approved secure process—not in a public email, slide, chat, or screenshot.

## Install on one authorized Windows 10/11 x64 lab PC

**This preview currently needs an administrator and 64-bit CPython 3.12 with `py.exe`. It is not a one-click signed `.exe` installer.** Only install it on a device you are authorized to test.

1. Copy and extract the complete `windows-agent` folder onto the PC using your approved method.
2. Open **PowerShell as Administrator**, change to the extracted folder, and run:

   ```powershell
   .\install.ps1
   ```

   The first run creates `%ProgramData%\CampusWatch\agent.json` and then stops intentionally. This is expected.
3. Open that file using your approved local admin process. Set these three fields; keep the other values supplied in the file:

   ```json
   {
     "api_base_url": "https://<approved-CampusWatch-host>",
     "sensor_id": "<this-PC's-unique-sensor-ID>",
     "sensor_token": "<this-PC's-matching-secret>"
   }
   ```

   Do not disable certificate verification or change `state_path` without IT approval. Keep the secret out of screenshots and tickets.
4. Return to the same elevated PowerShell window and run the installer **again**:

   ```powershell
   .\install.ps1
   ```

   It validates the config, installs the Windows service, and starts it as the lower-privilege `LocalService` account.
5. Check that the service is running:

   ```powershell
   Get-Service CampusWatchAgent
   ```

   In the CampusWatch site, open **Sensors & data → Managed Windows devices**. The PC should check in within three minutes. Check the local log at `%ProgramData%\CampusWatch\state\agent.log` if it does not; send only redacted errors to IT.

## What a successful test looks like

- The device is listed online in the operator console.
- After an approved lab event, a matching incident appears under **Investigations**.
- The agent log shows collection/delivery activity and the local pending outbox drains.

An online heartbeat alone does not mean events are being read or that the PC is protected. This preview provides telemetry and investigation only; it does not isolate endpoints, stop malware, or guarantee prevention. Keep automated firewall response off.

## For an easy public installer later

Before broad distribution, replace this administrator-led preview flow with a signed MSI/EXE, tested on supported Windows builds; add secure per-device enrollment, token expiry/revocation, and a managed way to grant Security-log Read permission. Until then, this is a controlled IT/lab installation—not a self-service installer for affiliates or employees.
