#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

$ServiceName = 'CampusWatchAgent'
$InstallDir = Join-Path $env:ProgramFiles 'CampusWatch'
$DataDir = Join-Path $env:ProgramData 'CampusWatch'
$StateDir = Join-Path $DataDir 'state'
$ConfigPath = Join-Path $DataDir 'agent.json'
$AgentScript = Join-Path $InstallDir 'campuswatch_agent.py'
$Python = Join-Path $InstallDir '.venv\Scripts\python.exe'

if (-not (Test-Path (Join-Path $PSScriptRoot 'campuswatch_agent.py'))) {
    throw 'Extract the complete windows-agent package and run install.ps1 from that folder.'
}
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    throw "Service $ServiceName already exists. Use the documented upgrade procedure; do not install over a running agent."
}

$Launcher = Get-Command py.exe -ErrorAction SilentlyContinue
if (-not $Launcher) { throw 'Install 64-bit CPython 3.12 and the Windows Python Launcher before installing this preview.' }
& py.exe -3.12 -c 'import sys; assert sys.version_info[:2] == (3,12); assert sys.maxsize > 2**32'
if ($LASTEXITCODE -ne 0) { throw 'A 64-bit CPython 3.12 installation is required by this preview installer.' }

New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir, $StateDir | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'campuswatch_agent.py') $InstallDir -Force
Copy-Item (Join-Path $PSScriptRoot 'requirements-win.lock') $InstallDir -Force

function Set-CampusWatchAcl([string]$Path, [string]$LocalServiceRights, [bool]$IsDirectory) {
    $acl = if ($IsDirectory) {
        [System.Security.AccessControl.DirectorySecurity]::new()
    } else {
        [System.Security.AccessControl.FileSecurity]::new()
    }
    $acl.SetAccessRuleProtection($true, $false)
    $systemSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $adminSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $serviceSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-19')
    $acl.SetOwner($adminSid)
    $inheritance = if ($IsDirectory) {
        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
            [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    } else {
        [System.Security.AccessControl.InheritanceFlags]::None
    }
    $propagation = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $serviceRights = [System.Enum]::Parse([System.Security.AccessControl.FileSystemRights], $LocalServiceRights)
    $rules = @(
        [System.Security.AccessControl.FileSystemAccessRule]::new(
            $systemSid, [System.Security.AccessControl.FileSystemRights]::FullControl,
            $inheritance, $propagation, $allow),
        [System.Security.AccessControl.FileSystemAccessRule]::new(
            $adminSid, [System.Security.AccessControl.FileSystemRights]::FullControl,
            $inheritance, $propagation, $allow),
        [System.Security.AccessControl.FileSystemAccessRule]::new(
            $serviceSid, $serviceRights,
            $inheritance, $propagation, $allow)
    )
    foreach ($rule in $rules) { [void]$acl.AddAccessRule($rule) }
    Set-Acl -LiteralPath $Path -AclObject $acl

    $verified = Get-Acl -LiteralPath $Path
    if (-not $verified.AreAccessRulesProtected) { throw "ACL inheritance remains enabled on $Path" }
    $approved = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-19')
    foreach ($rule in $verified.Access) {
        $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        if ($sid -notin $approved -or $rule.AccessControlType -ne $allow) {
            throw "Unexpected access-control entry remains on $Path"
        }
    }
}

# Build a new explicit allowlist DACL for every existing data item. This removes stale
# explicit ACEs (including Users/Everyone) rather than leaving them behind on upgrades.
Set-CampusWatchAcl $DataDir 'ReadAndExecute' $true
Set-CampusWatchAcl $StateDir 'Modify' $true
if (Test-Path $ConfigPath) { Set-CampusWatchAcl $ConfigPath 'Read' $false }
foreach ($item in Get-ChildItem -LiteralPath $DataDir -Force -Recurse -ErrorAction Stop) {
    if ($item.FullName -eq $ConfigPath) {
        Set-CampusWatchAcl $item.FullName 'Read' $false
    } elseif ($item.FullName -eq $StateDir -or
              $item.FullName.StartsWith($StateDir + '\\', [System.StringComparison]::OrdinalIgnoreCase)) {
        Set-CampusWatchAcl $item.FullName 'Modify' $item.PSIsContainer
    } else {
        Set-CampusWatchAcl $item.FullName 'ReadAndExecute' $item.PSIsContainer
    }
}

if (-not (Test-Path $ConfigPath)) {
    Copy-Item (Join-Path $PSScriptRoot 'agent.example.json') $ConfigPath
    Set-CampusWatchAcl $ConfigPath 'Read' $false
    Write-Host "Created $ConfigPath with restricted ACLs. Edit it with this device's unique sensor ID and token, then rerun install.ps1."
    throw 'Configuration template created; service was not installed or started.'
}
Set-CampusWatchAcl $ConfigPath 'Read' $false

if (-not (Test-Path $Python)) {
    & py.exe -3.12 -m venv (Join-Path $InstallDir '.venv')
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the isolated agent Python environment.' }
}
& $Python -m pip install --disable-pip-version-check --require-hashes -r (Join-Path $InstallDir 'requirements-win.lock')
if ($LASTEXITCODE -ne 0) { throw 'Could not install the hash-locked Windows service dependency.' }
& $Python $AgentScript --check-config
if ($LASTEXITCODE -ne 0) { throw 'Agent config is invalid; no service was installed.' }

# LocalService is deliberately less privileged than LocalSystem. Security log read access must be granted
# separately by organizational policy; the installer never changes Windows event-log ACLs.
& $Python $AgentScript --install --startup auto --username 'NT AUTHORITY\LocalService' --wait 30
if ($LASTEXITCODE -ne 0) { throw 'pywin32 could not register the Windows service.' }
& sc.exe failure $ServiceName reset= 86400 actions= restart/60000/restart/60000/restart/300000 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not configure service recovery actions.' }
Start-Service -Name $ServiceName
(Get-Service -Name $ServiceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
Write-Host 'CampusWatch agent service is running as NT AUTHORITY\LOCAL SERVICE.'
Write-Host "Agent log: $(Join-Path $StateDir 'agent.log')"
Write-Host 'Verify heartbeats in CampusWatch > Sensors & data > Managed Windows devices.'
