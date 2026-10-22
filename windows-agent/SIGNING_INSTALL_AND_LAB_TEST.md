# CampusWatch Windows preview: signing, install, and safe lab test

## Important status

The current package is **not an `.exe`**. It contains Python agent source and an administrator-run PowerShell installer. It is unsigned and has not completed native Windows acceptance, so use it only on an authorized lab PC. The agent runs as a background service, writes a local log, and sends telemetry to the CampusWatch server; it does not show pop-ups or block attacks.

## 1. Sign it legitimately—do not bypass SmartScreen

There is no legitimate switch that makes SmartScreen trust an unknown unsigned installer. Do not disable Defender/SmartScreen, add broad exclusions, use `Set-ExecutionPolicy Bypass`, or tell users to click through a warning for an unverified file.

Before broad distribution:

1. Produce and test a real installer (MSI/EXE) on supported Windows builds. The current Python source package cannot be signed as an `.exe` because no `.exe` exists.
2. Obtain a trusted code-signing certificate for the publisher—through an approved public CA or Microsoft's Artifact Signing. For organization-managed lab PCs, an internal code-signing certificate can be deployed by IT policy to those managed PCs. Protect the private key in a hardware-backed or managed signing service; never put it in the installer or source repository.
3. Sign the final installer and every executable/script users run, then timestamp and verify. Sign only after the build is final; any later edit invalidates the signature.

With the Windows SDK's `signtool.exe`, a future signed installer can be signed using the publisher certificate thumbprint and your certificate provider's RFC 3161 timestamp URL:

```powershell
signtool sign /sha1 <CERTIFICATE_THUMBPRINT> /fd SHA256 /tr <RFC3161_TIMESTAMP_URL> /td SHA256 .\CampusWatchSetup.exe
signtool verify /pa /all /v .\CampusWatchSetup.exe
```

To sign the current PowerShell installer script from a Windows build machine where the approved certificate and private key are already installed in the user's certificate store:

```powershell
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
  Where-Object { $_.Subject -like '*<APPROVED_PUBLISHER_NAME>*' } |
  Select-Object -First 1
if (-not $cert) { throw 'Approved code-signing certificate not found.' }
Set-AuthenticodeSignature -FilePath .\install.ps1 -Certificate $cert `
  -HashAlgorithm SHA256 -TimestampServer '<RFC3161_TIMESTAMP_URL>'
Get-AuthenticodeSignature .\install.ps1 |
  Format-List Status,StatusMessage,SignerCertificate
```

Replace placeholders with the certificate provider's actual values. Do not export or paste private-key passwords into scripts or chat. Confirm the signature status is `Valid` before distributing the signed artifact.

**Signing is not a guaranteed SmartScreen bypass.** Microsoft says new signed apps can still show an unrecognized-app warning until reputation develops; EV certificates no longer automatically skip that warning. On managed lab PCs, IT can approve the exact publisher/package with an appropriate managed policy after review. Do not weaken protection for all users.

## 2. Install the current preview on one authorized lab PC

### IT prerequisites (before a user runs the installer)

- A stable HTTPS CampusWatch address with a trusted certificate. A free ngrok address is temporary and may change; it is for a demo, not a fleet rollout.
- A unique sensor ID and random secret for this PC registered on the server as source type `endpoint-agent`. Repeat with a different ID/secret for each PC; this preview has no self-service enrollment.
- IT-granted **read-only** Security event-channel access for `NT AUTHORITY\LOCAL SERVICE` via approved Group Policy. Never grant Write or Clear.
- 64-bit CPython 3.12 and the Windows Python Launcher (`py.exe`) on the PC; elevated PowerShell is required.

### Commands (run by the PC administrator)

1. Download the complete Windows agent ZIP from your approved source. Open **PowerShell as Administrator**. Set the paths to the ZIP you downloaded and a new extraction folder, then extract:

   ```powershell
   $Zip = Join-Path $HOME 'Downloads\CampusWatch-windows-agent-preview.zip'
   $Target = Join-Path $HOME 'Desktop\CampusWatch-agent-preview'
   if (Test-Path $Target) { throw "Choose a new empty extraction path: $Target" }
   Expand-Archive -LiteralPath $Zip -DestinationPath $Target
   Set-Location (Join-Path $Target 'windows-agent')
   py -3.12 -c "import struct,sys; assert sys.version_info[:2] == (3,12) and struct.calcsize('P') == 8; print('64-bit Python 3.12 OK')"
   ```

2. Run the installer once:

   ```powershell
   .\install.ps1
   ```

   **Expected:** it creates `%ProgramData%\CampusWatch\agent.json` and stops without installing the service. That first-run stop is intentional.

3. Edit the config locally as administrator:

   ```powershell
   notepad.exe "$env:ProgramData\CampusWatch\agent.json"
   ```

   Replace the example values for `api_base_url`, `sensor_id`, and `sensor_token` with the approved HTTPS URL and this PC's unique credentials. Keep other values unchanged. Do not copy the secret into chat, slides, screenshots, or tickets.

4. Run the installer a second time:

   ```powershell
   Set-Location (Join-Path $Target 'windows-agent')
   .\install.ps1
   ```

   It validates the config and starts the `CampusWatchAgent` service as `LocalService`.

5. Verify service and local log:

   ```powershell
   Get-Service CampusWatchAgent
   Get-Content "$env:ProgramData\CampusWatch\state\agent.log" -Tail 30
   ```

   Confirm **Running**, then look for the device under **Sensors & data → Managed Windows devices** within three minutes. The log may contain sensitive host/account metadata; share only redacted error lines with IT.

If Windows blocks the unsigned preview, stop and ask IT to review/sign/allow the exact verified package. Do not turn off SmartScreen/Defender or weaken PowerShell policy to force it through.

## 3. One controlled end-to-end detection test

Use only an authorized, non-production lab PC and a dedicated disposable local test account. Confirm the organization's lockout policy before testing. Do **not** run a password-guessing tool or test a production account.

1. On the isolated lab server, temporarily set `CW_AUTH_FAILURE_THRESHOLD=3` and `CW_AUTH_FAILURE_WINDOW_SECONDS=60`. Confirm `CW_FIREWALL_ENABLED=false` and `CW_AUTO_BLOCK=false`; restart the API. Do not use the test threshold outside this lab.
2. Start the agent and wait for its log to say it initialized the Security cursor. The agent starts at the current tail and does not backfill earlier events.
3. For the dedicated local test account only, generate three approved failed sign-in attempts within 60 seconds. Do not continue if the lockout policy or account state is unclear. Domain-account failures may be logged only on a domain controller, not this endpoint.
4. Confirm the endpoint itself recorded Event ID 4625 (run PowerShell as administrator; output is limited to time and ID):

   ```powershell
   Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddMinutes(-5)} -MaxEvents 10 |
     Select-Object TimeCreated,Id
   ```

5. Check `%ProgramData%\CampusWatch\state\agent.log` for collection/delivery, then open **Investigations** and verify one `AUTH_FAILURE` incident for the expected host and sensor ID. This verifies telemetry-to-detection, not endpoint prevention.
6. Restore the normal threshold (10 within 60 seconds), restart the API, and keep firewall response and auto-block disabled.

## Official Microsoft references

- [SmartScreen reputation for Windows app developers](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation)
- [SignTool reference](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)
- [PowerShell `Set-AuthenticodeSignature`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature?view=powershell-7.6)
