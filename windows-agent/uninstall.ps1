#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$ServiceName = 'CampusWatchAgent'
$InstallDir = Join-Path $env:ProgramFiles 'CampusWatch'
$DataDir = Join-Path $env:ProgramData 'CampusWatch'
$Python = Join-Path $InstallDir '.venv\Scripts\python.exe'
$AgentScript = Join-Path $InstallDir 'campuswatch_agent.py'

$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($service) {
    if ($service.Status -ne 'Stopped') { Stop-Service -Name $ServiceName -Force }
    if (Test-Path $Python -and Test-Path $AgentScript) {
        & $Python $AgentScript --remove --wait 30
        if ($LASTEXITCODE -ne 0) { throw 'pywin32 could not remove the Windows service; inspect Services and retry.' }
    } else {
        & sc.exe delete $ServiceName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not remove the service registration.' }
    }
}
if (Test-Path $InstallDir) { Remove-Item -LiteralPath $InstallDir -Recurse -Force }
Write-Host 'Service and installed binaries removed.'
Write-Host "Configuration, durable outbox/cursors, and logs remain at $DataDir. Review retention policy before manually removing them."
