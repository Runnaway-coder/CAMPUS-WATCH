# CampusWatch real-test guide (staging only)

**Goal:** validate one authorized Windows 10/11 lab endpoint end to end: authenticated heartbeat → selected Windows Event Log collection → authenticated ingestion/receipt → detection → operator investigation.

**This does not make CampusWatch a full EDR or a multi-company service.** The Windows agent is an unsigned, telemetry-only preview and has not been accepted on native Windows. It cannot isolate or control the endpoint. The current temporary Sandbox preview has no sensor configured: **do not send company or personal telemetry to it.** Deploy a separate staging instance that you control.

I cannot execute commands on your PC from this session. You run the local steps below. Do not send passwords, operator tokens, sensor tokens, private keys, real user names, or raw event logs in chat.

## 1. What you need before starting

- Written authorization to test the chosen device, account, server, and data path.
- One non-production Windows 10/11 **x64 lab PC** and a dedicated test account. Confirm the organization's account-lockout policy before generating failed logons.
- A staging server you administer, preferably an approved Linux host with Docker Compose, a DNS name, and an organization-approved TLS reverse proxy. The Windows PC must reach the staging name over HTTPS. Keep the app port private; `compose.yaml` binds Uvicorn to `127.0.0.1:8000` for the reverse proxy.
- Administrator-approved PowerShell and 64-bit CPython 3.12 plus `py.exe` on the Windows PC.
- Approved read-only access for the agent's `NT AUTHORITY\LOCAL SERVICE` identity to the Windows **Security** event channel. Your IT administrator must grant only Read permission through approved Group Policy and preserve existing event-log ACLs. The installer does not change event-log permissions.

An HTTPS staging gateway is required for a real staging pilot whenever the agent and server are on different machines. If both are on the same authorized lab PC, you can instead do the loopback-only development check below; that is not staging and must not be exposed to a network. Do not use the public Sandbox preview as a substitute.

## 1A. Optional same-PC loopback development check (not staging)

The agent allows cleartext HTTP only for `localhost`, `127.0.0.1`, or `::1`. Both the CampusWatch API and Windows agent must run on the **same MASH-PC**. `0.0.0.0` is a wildcard bind to all IPv4 interfaces—not a loopback address. If the server is currently bound to `0.0.0.0:8000`, stop it and restart it bound only to `127.0.0.1:8000` before testing. The documented local command is:

```powershell
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

If using the supplied Docker Compose file, its host-side port mapping is already `127.0.0.1:8000:8000`; do not add a public port mapping or port-forward. In the agent configuration, use `api_base_url` `http://127.0.0.1:8000`. For local development, set these keys in the server's private `.env`, replacing both secret placeholders with **different** random values of at least 32 characters:

```dotenv
CW_PRODUCTION=false
CW_OPERATOR_TOKEN=<unique-operator-secret>
CW_SENSOR_TOKENS_JSON={"mash-pc-lab-01":"<different-unique-sensor-secret>"}
CW_SENSOR_SOURCE_TYPES_JSON={"mash-pc-lab-01":["endpoint-agent"]}
CW_ALLOWED_ORIGINS=http://127.0.0.1:8000
CW_AUTH_FAILURE_THRESHOLD=3
CW_AUTH_FAILURE_WINDOW_SECONDS=60
CW_FIREWALL_ENABLED=false
CW_FIREWALL_DRY_RUN=true
CW_AUTO_BLOCK=false
```

### Run the local test on MASH-PC

1. Generate **two separate** values locally (one operator token, one sensor token) and save them in an approved password manager. For example, run this in PowerShell twice; never paste the outputs into chat:

   ```powershell
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```

2. In `C:\Users\Administrator\Desktop\cw\campuswatch`, update the existing private `.env` (do not overwrite it blindly) with the keys above. Use the operator value for `CW_OPERATOR_TOKEN`; use the other value in `CW_SENSOR_TOKENS_JSON`. The sensor ID must match in both JSON maps and the agent config. Keep `.env` private and do not commit it.
3. Stop the current API process from its own terminal with `Ctrl+C`. From the project directory, start it in a new PowerShell window using the same Python environment that has the project dependencies installed. If the project has a `.venv`, for example:

   ```powershell
   Set-Location 'C:\Users\Administrator\Desktop\cw\campuswatch'
   .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```

   Do not start a second server if the port is already occupied. In another PowerShell window, check the listener:

   ```powershell
   Get-NetTCPConnection -LocalPort 8000 -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess
   ```

   The acceptable local bind is `127.0.0.1` (or `::1`), **not** `0.0.0.0`. Then check `http://127.0.0.1:8000/healthz` and open `http://127.0.0.1:8000` for the operator console.
4. In `%ProgramData%\CampusWatch\agent.json`, set `api_base_url` to `http://127.0.0.1:8000`, `sensor_id` to `mash-pc-lab-01`, and `sensor_token` to the matching sensor secret from `.env`. Keep the other template values unless you have a reviewed reason to change them. Use an approved local method to edit the protected config; do not include the token in screenshots or messages.
5. If `CampusWatchAgent` is already installed, **do not run the installer again**; restart the existing service from elevated PowerShell after the config edit:

   ```powershell
   Restart-Service CampusWatchAgent
   Get-Service CampusWatchAgent
   ```

   If it is not installed, follow Section 4: first run `windows-agent\install.ps1` from elevated PowerShell to create the config template; edit the config; then rerun the installer. The agent requires 64-bit CPython 3.12 and `py.exe`. If your approved process blocks Security-log Read for LocalService, ask IT to grant read-only access; do not change Write/Clear rights.
6. In the console, sign in using the local operator token and wait up to three minutes for **Sensors & data → Managed Windows devices** to show the heartbeat. Check the local agent log at `%ProgramData%\CampusWatch\state\agent.log`; redact it before sharing any excerpts.
7. Only after the agent has initialized its Event Log cursor, run the approved lab-only failed-logon test described in Section 5. Check **Investigations** for `AUTH_FAILURE`. Keep firewall enforcement and auto-block disabled.

Do not send HTTP traffic over Wi-Fi, LAN, VPN, or between hosts. This exception is only a local development check; it does not provide TLS, production security, or staging acceptance.

If the CampusWatch API is running in the Manus Sandbox or on another computer, `127.0.0.1` from MASH-PC points back to MASH-PC and will not reach that server. In that case, wait for an approved HTTPS gateway rather than changing the agent URL to `http://<remote-host>`.

## 2. Files in the release

Extract `CampusWatch-enterprise.zip` on the staging host. The complete release includes:

- `app/`, `compose.yaml`, `Dockerfile`, `.env.example` — service, console, and deployment files.
- `windows-agent/` — agent source, hash-locked Windows requirements, example config, installer/uninstaller, and detailed agent README.
- `README.md`, `PRODUCTION_READINESS.md`, `DELIVERY_NOTES.md` — API, architecture, verification, and remaining acceptance gates.

Verify the download against `CampusWatch-enterprise.zip.sha256`. Keep `.env` and agent configuration outside source control and limit access to administrators/service accounts.

## 3. Prepare the staging server

1. Extract the release on the approved host and enter the project directory.
2. Copy `.env.example` to `.env`. Generate **two different** random secrets on that host or in your secret manager: one operator token and one Windows sensor token. For example, on the host you may generate a value with:

   ```bash
   python3 -c 'import secrets; print(secrets.token_urlsafe(48))'
   ```

   Run it separately for each secret. Never reuse the preview token, and never paste either secret into chat.

3. Edit `.env` for this isolated lab. Replace every placeholder; use your actual HTTPS origin and independently generated secrets:

   ```dotenv
   CW_PRODUCTION=true
   CW_ORGANIZATION=Authorized Lab
   CW_NODE_ID=cw-staging-01
   CW_OPERATOR_TOKEN=<unique-operator-secret>
   CW_SENSOR_TOKENS_JSON={"cw-lab-win-01":"<different-unique-sensor-secret>"}
   CW_SENSOR_SOURCE_TYPES_JSON={"cw-lab-win-01":["endpoint-agent"]}
   CW_ALLOWED_ORIGINS=https://<your-approved-staging-host>
   CW_FIREWALL_ENABLED=false
   CW_FIREWALL_DRY_RUN=true
   CW_AUTO_BLOCK=false
   CW_AUTH_FAILURE_THRESHOLD=3
   CW_AUTH_FAILURE_WINDOW_SECONDS=60
   ```

   The threshold of 3 is **only for this isolated staging exercise** and must not be copied into production without review. If lowering it is not approved, retain the default (10 in 60 seconds) and confirm the lab account's lockout policy can safely accommodate the test. Endpoint-agent events are not eligible for automatic firewall response.

4. Restrict `.env` to the service administrator (for example, `chmod 600 .env` on Linux). Configure the organization-approved reverse proxy to terminate TLS for the staging hostname and forward to `127.0.0.1:8000`. Restrict direct access to port 8000. Do not expose Uvicorn directly.
5. Start the service from the project directory:

   ```bash
   docker compose up -d --build
   docker compose ps
   docker compose logs --tail=50 campuswatch
   ```

6. From an approved operator browser, open `https://<your-approved-staging-host>`, sign in with the **staging operator token**, and confirm the service responds. The temporary Sandbox token is unrelated and will not authenticate to this new staging instance.

## 4. Install the Windows preview agent

1. Copy/extract the `windows-agent` folder onto the lab PC using your approved transfer method. Confirm CPython 3.12 x64 and the `py.exe` launcher are installed.
2. Open **PowerShell as Administrator**, change to the extracted `windows-agent` folder, and run:

   ```powershell
   .\install.ps1
   ```

   The first run is expected to create `%ProgramData%\CampusWatch\agent.json` with restricted ACLs and stop without installing the service.

3. Using your approved secure local process, edit that file with this PC's unique sensor ID and the **sensor token** that matches the server environment. Set `api_base_url` to `https://<your-approved-staging-host>` (no trailing API path). Keep the supplied `state_path` unless your administrator has approved another path. Do not copy the real token into chat, tickets, screenshots, or source files.
4. Rerun `install.ps1` from elevated PowerShell. It checks the configuration and installs/starts the service as **LocalService**. Do not bypass your organization's PowerShell execution policy; ask your administrator if it blocks the script.
5. Check service status and its local log using approved admin access. The documented log is `%ProgramData%\CampusWatch\state\agent.log`. If the Security channel read permission is missing, stop and have IT provision the approved **read-only** grant—do not grant Write or Clear.

## 5. Run the controlled detection test

1. Leave the agent running and open **Sensors & data → Managed Windows devices** in the staging console. Wait up to three minutes for the authenticated heartbeat. Confirm the listed host is your lab PC. A heartbeat proves only that the configured agent reached the server; it is not proof of protection.
2. **After** the agent has started and initialized its event-log cursor, use the dedicated lab account to generate three controlled failed logons within 60 seconds (only if the threshold and lockout policy above were approved). Prefer a local lab account or an approved test method that creates Event ID 4625 in this endpoint's own Security log; domain failures may be recorded only on a domain controller, which this agent does not monitor. Do not use a production account or perform password guessing. If you cannot guarantee the account will not lock, do not run this step; ask your administrator for an approved test method.
3. Allow for the 30-second default poll interval and processing. Open **Investigations** and look for an `AUTH_FAILURE` incident tied to the lab endpoint/test account. Review the sensor ID, event time, and evidence. The event should be processed through the authenticated receipt flow. Do not enable firewall response for this endpoint test.
4. If using a Defender alert instead, use only an organization-approved, harmless Microsoft/vendor test procedure in the isolated lab. The agent forwards selected Defender event IDs 1116/1121 as security alerts; do not download or run malware to create a test.

**Important cursor behavior:** on first service run the agent starts at the current Event Log tail and does not backfill pre-install events. Generate the test only after the service is running. If a record cannot be normalized, the agent holds the cursor rather than silently skipping it.

## 6. What counts as a pass

- Staging console loads only through the approved HTTPS host; direct app port access is blocked.
- The lab device heartbeat appears and changes offline after service stop/heartbeat expiry as expected.
- The authorized post-start failed-logon records reach the service; the staging threshold produces the expected incident; the incident identifies the endpoint source without implying endpoint response capability.
- Firewall enforcement and automatic blocking remain disabled throughout.

This validates **one Windows telemetry path only**. It does not validate packet capture, every Windows build, notification reliability, a production SLO, automatic response, phones/TVs, tenant isolation, or protection against all attacks.

## 7. If a step fails / clean up

- **No heartbeat:** verify service status; HTTPS reachability and certificate trust; matching sensor ID/token on both ends; `endpoint-agent` source mapping; server logs; and the agent log. Never share the token or raw logs—share only a redacted error type/status and the step number.
- **Heartbeat but no incident:** confirm the event happened after cursor initialization, check the approved Security channel read grant, verify Event ID 4625 is present locally, and confirm the same account generated the approved number of failures inside the 60-second window.
- **After testing:** stop the service and follow `windows-agent/uninstall.ps1` only if you intend to remove it; uninstall preserves `%ProgramData%\CampusWatch` state/config/logs. Retain or remove those files only under your organization's retention process. To revoke the lab sensor credential, remove its token/source mapping from protected server config and restart the staging service. Keep the test isolated; do not migrate its database or secrets into production.

For a synthetic API smoke test, see the event example in `README.md`; label that evidence as synthetic. An API-posted example tests ingestion/detection contracts, **not** a real Windows sensor.
