# CampusWatch one-pass test runbook

**Scope:** finish the verified MASH-PC loopback test, then test one additional authorized Windows endpoint. This is a lab validation plan, not production approval.

## Current result — already passed

Based on the results you reported, the MASH-PC test has already verified:

`Windows Security Event 4625 → CampusWatch agent → authenticated API → AUTH_FAILURE incident`

The event was attributed to sensor `mash-pc-lab-01` with source type `endpoint-agent`. **Do not repeat the direct API smoke test or the same logon test just to prove this again.**

## A. Close out the MASH-PC loopback test

1. Keep the API bound to **`127.0.0.1:8000` only**. `0.0.0.0` listens on all IPv4 interfaces. The loopback URL is valid only because the API and agent are on MASH-PC together.
2. Keep `CW_FIREWALL_ENABLED=false`, `CW_FIREWALL_DRY_RUN=true`, and `CW_AUTO_BLOCK=false`.
3. After the short threshold test is over, restore the normal threshold in the local `.env`:

   ```dotenv
   CW_AUTH_FAILURE_THRESHOLD=10
   CW_AUTH_FAILURE_WINDOW_SECONDS=60
   ```

   Restart the API so the new setting loads. Do not use the test threshold of 3 outside the isolated lab exercise.
4. Optional closeout: verify the agent outbox is empty (a zero count means no queued events remain), then restart the Windows service once and confirm it returns to Running and heartbeats again. This is not required to repeat the already-passed detection test.

## B. One-pass test on a second Windows PC

**Hard prerequisite:** an organization-approved HTTPS hostname and certificate reachable by the second PC. You currently reported that this is **not available**, so stop at Step 1 until IT provisions it. Do not send HTTP to another host, expose the loopback listener, or use the temporary Sandbox preview for company telemetry.

1. **Ask IT for the HTTPS endpoint.** It should terminate trusted TLS on port 443 and reverse-proxy to CampusWatch on `127.0.0.1:8000`. Block direct external access to port 8000. The second PC must trust the certificate and resolve the hostname. No certificate warnings or TLS bypasses.
2. **Provision a unique sensor identity for each test PC.** On the server's protected `.env`, create separate random 32+ character operator and sensor secrets. Never reuse the MASH-PC token. For a second test PC, use a new sensor ID such as `cw-lab-win-02` and configure matching maps:

   ```dotenv
   CW_PRODUCTION=true
   CW_OPERATOR_TOKEN=<new-operator-secret>
   CW_SENSOR_TOKENS_JSON={"cw-lab-win-02":"<unique-sensor-secret>"}
   CW_SENSOR_SOURCE_TYPES_JSON={"cw-lab-win-02":["endpoint-agent"]}
   CW_ALLOWED_ORIGINS=https://<approved-staging-host>
   CW_AUTH_FAILURE_THRESHOLD=3
   CW_AUTH_FAILURE_WINDOW_SECONDS=60
   CW_FIREWALL_ENABLED=false
   CW_FIREWALL_DRY_RUN=true
   CW_AUTO_BLOCK=false
   ```

   Use the threshold of 3 only for this authorized, isolated lab test, then restore it to 10. Keep both secrets in your approved secret manager, not in chat or source control. Restart the API after changing `.env`.
3. **Verify HTTPS before installing the agent.** From the second PC, confirm TCP 443 is reachable and `https://<approved-staging-host>/healthz` returns 200 with no certificate warning. Open the same HTTPS origin in the operator browser and sign in with the new operator token.
4. **Prepare the second PC.** Use an authorized, non-production Windows 10/11 x64 device, elevated PowerShell, 64-bit CPython 3.12 and `py.exe`. Have IT grant the `NT AUTHORITY\LOCAL SERVICE` account read-only access to that PC's Windows Security event channel through approved Group Policy; do not grant Write or Clear.
5. **Configure its agent.** Use the approved secure local process to set the agent's `api_base_url` to `https://<approved-staging-host>`, its unique `sensor_id` to `cw-lab-win-02`, and `sensor_token` to the matching server secret. Leave TLS certificate verification enabled. If the agent is not installed, follow `windows-agent/README.md`: first installer run creates the config and stops; fill it in, then run the installer again. If it is already installed, edit the config and restart `CampusWatchAgent`—do not reinstall over the running service.
6. **Verify heartbeat.** Start the agent. Within three minutes, confirm the second PC appears online in **Sensors & data → Managed Windows devices** with the expected sensor/host. If not, stop and diagnose TLS reachability, service status, sensor ID/token/source mapping, and Security-log Read permission before creating test events.
7. **Generate one controlled detection.** After the agent initializes its cursor, create the approved number of failed logons within 60 seconds using a dedicated lab account and lockout policy. Prefer a test that creates Event ID 4625 in the endpoint's own Security log; domain logons may be recorded only on a domain controller. Never use a production account or password guessing. Wait for collection and receipt processing.
8. **Verify once in Investigations.** Confirm one `AUTH_FAILURE` incident with the new sensor ID, `endpoint-agent` source type, expected host, and test evidence. Confirm the local outbox drains; retain the test record under your lab policy. Do not enable firewall response or auto-block.
9. **Restore and close.** Restore `CW_AUTH_FAILURE_THRESHOLD=10` and the 60-second window; restart the API. Keep firewall and auto-block disabled. If the sensor was temporary, revoke its credential through protected server configuration and restart the service; then stop/uninstall the lab agent only under your retention process.

## Pass criteria and limits

Pass means the second PC authenticated over trusted HTTPS, heartbeated, delivered real post-start Event 4625 records, and produced the expected incident. It does **not** prove full EDR coverage, endpoint isolation, fleet scalability, multi-company isolation, signed Windows distribution, or production readiness. Keep the current loopback test local; a second-PC test cannot begin until Step 1 is complete.
