<#
.SYNOPSIS
  Moves Nova Hub to its Windows service and repairs the service. Run on the Hub server as an administrator.

.DESCRIPTION
  1. Stops a Nova Hub console instance (python -m hhd serve) on the Hub port. Other processes are never touched.
  2. (Re)registers the NovaHub service with the venv's pywin32 host (python -m hhd.winservice), as NT SERVICE\NovaHub,
     Automatic (Delayed Start), restart on failure, with the same settings Install-NovaHub.ps1 writes.
  3. Hands saved credentials of the console user over to the service account (run it as that user).
  4. Starts the service and prints its status and the "Hosting: service=" log line.
  Paths and port come from <InstallDir>\install.json. Database, settings and certificates are not changed.

.EXAMPLE
  .\Repair-NovaHubService.ps1
  .\Repair-NovaHubService.ps1 -InstallDir "C:\Program Files\Nova Hub" -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
  [string]$InstallDir = (Join-Path $env:ProgramFiles "Nova Hub"),
  [string]$ServiceName = "",
  [string]$DataDir = "",
  [int]$Port = 0,
  [int]$TimeoutSeconds = 90
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$DryRun = [bool]$WhatIfPreference
. (Join-Path $PSScriptRoot "NovaHub.Setup.ps1")

function Note([string]$t) { Write-Host "    $t" }
function Step([string]$target, [string]$what, [scriptblock]$body) {
  if ($DryRun) { Write-Host "    would: $what ($target)" -ForegroundColor DarkGray; return }
  Write-Host "    $what" ; & $body
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $DryRun -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run this from an elevated PowerShell (Run as administrator). Use -WhatIf to see the steps." }

$sf = Join-Path $InstallDir "install.json"
if (-not (Test-Path -LiteralPath $sf)) { throw "No Nova Hub install in $InstallDir ($sf missing). Run NovaHub-Setup.exe first." }
$st = Get-Content -LiteralPath $sf -Raw | ConvertFrom-Json
function Pick($explicit, [string]$name, $default) { if ($explicit) { return $explicit }; if ($st.PSObject.Properties[$name] -and $st.$name) { return $st.$name }; return $default }
$ServiceName = Pick $ServiceName "ServiceName" "NovaHub"
$DataDir = Pick $DataDir "DataDir" (Join-Path $env:ProgramData "NovaHub")
$Port = [int](Pick $Port "Port" 8443)
$LogDir = Pick "" "LogDir" (Join-Path $DataDir "logs")
$BindAddress = Pick "" "BindAddress" "0.0.0.0"
$TlsCertPem = Pick "" "TlsCertPem" ""
$TlsKeyPem = Pick "" "TlsKeyPem" ""
$PyHome = Join-Path $InstallDir "python"
$Venv = Join-Path $InstallDir "venv"
$AppDir = Join-Path $InstallDir "app"
$VenvPython = Join-Path $Venv "Scripts\python.exe"
$CfgPath = Join-Path $DataDir "appsettings.Local.json"
$Account = "NT SERVICE\$ServiceName"
if (-not (Test-Path -LiteralPath $VenvPython)) { throw "Not found: $VenvPython. Run NovaHub-Setup.exe to repair the files." }

Write-Host "==> Repair $ServiceName$(if ($DryRun) { ' (dry run: nothing is changed)' })" -ForegroundColor Cyan
Note "Install folder : $InstallDir"
Note "Data folder    : $DataDir"
Note "Port           : $Port"

# 1. console instance
$procs = Get-HubConsoleProcesses -Port $Port -ServiceName $ServiceName
if (@($procs).Count) {
  Step "port $Port" "stop Nova Hub console instance(s): $((@($procs) | ForEach-Object { "$($_.Name) $($_.Id)" }) -join ', ')" {
    if (-not (Stop-HubConsoleProcesses $procs $Port)) { throw "Port $Port is still in use after stopping the console instance." }
  }
}
else { Note "No Nova Hub console instance on port $Port." }
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne "Stopped") { Step $ServiceName "stop service" { Stop-Service -Name $ServiceName -Force; $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(60)) } }

# 2. register
$sp = Join-Path $Venv "Lib\site-packages"
$envv = @("HHD_SERVICE=1", "HHD_SERVICE_NAME=$ServiceName", "HHD_CONFIG=$CfgPath", "HHD_PORT=$Port", "HHD_HOST=$BindAddress",
          "HHD_WEB_ROOT=$(Join-Path $AppDir 'wwwroot')", "HelpDesk__DataDirectory=$(Join-Path $DataDir 'data')", "HelpDesk__LogDirectory=$LogDir",
          "PYTHONDONTWRITEBYTECODE=1", "PYTHONUTF8=1", "PYTHONHOME=$PyHome",
          "PYTHONPATH=$AppDir;$sp;$(Join-Path $sp 'win32');$(Join-Path $sp 'win32\lib');$(Join-Path $sp 'Pythonwin')")
if ($TlsCertPem) { $envv += @("HHD_TLS_CERT=$TlsCertPem", "HHD_TLS_KEY=$TlsKeyPem") }
$key = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
$ip0 = if ($svc) { "$((Get-ItemProperty -Path $key -Name ImagePath -ErrorAction SilentlyContinue).ImagePath)" } else { "" }
$isNssm = $ip0 -match 'nssm'
if ($isNssm) { $envv = @($envv | Where-Object { $_ -notmatch '^PYTHON(HOME|PATH)=' }); Note "Service host: NSSM (kept)." }
$verb = if ($svc) { "update" } else { "install" }
if (-not $isNssm) {
Step $ServiceName "register the service (python -m hhd.winservice --startup delayed $verb)" {
  $env:HHD_SERVICE_NAME = $ServiceName
  Push-Location $AppDir
  try { [void](Invoke-HubNative $VenvPython @("-m", "hhd.winservice", "--startup", "delayed", $verb) "pywin32 service $verb") }
  finally { Pop-Location; Remove-Item Env:\HHD_SERVICE_NAME -ErrorAction SilentlyContinue }
}
Step $ServiceName "service host files (python312.dll, pywin32) next to pythonservice.exe" {
  $ip = (Get-ItemProperty -Path $key -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
  $exe = Get-HubServiceExePath $ip
  if (-not $exe) { $exe = Join-Path $Venv "pythonservice.exe" }
  if (-not (Test-Path -LiteralPath $exe)) { Copy-Item -LiteralPath (Join-Path $sp "win32\pythonservice.exe") -Destination $exe -Force }
  $src = Get-HubHostDllSources $PyHome $sp
  foreach ($n in $src.Keys) { Copy-Item -LiteralPath $src[$n] -Destination (Split-Path -Parent $exe) -Force }
  $missing = Get-HubMissingHostDlls (Split-Path -Parent $exe)
  if ($missing.Count) { throw "The service host $exe is missing $($missing -join ', ')." }
  Set-ItemProperty -Path "$key\PythonClass" -Name "(default)" -Value "$AppDir\hhd\winservice.NovaHubService"
}
}
Step $ServiceName "Automatic (Delayed Start), account $Account, restart on failure, settings" {
  [void](Invoke-HubNative "sc.exe" (Get-HubScStartArgs $ServiceName "Nova Hub") "sc.exe config start")
  [void](Invoke-HubNative "sc.exe" (Get-HubScAccountArgs $ServiceName $Account) "sc.exe config obj")
  New-ItemProperty -Path $key -Name "Environment" -PropertyType MultiString -Value $envv -Force | Out-Null
  [void](Invoke-HubNative "sc.exe" (Get-HubScFailureArgs $ServiceName) "sc.exe failure")
  [void](Invoke-HubNative "sc.exe" (Get-HubScFailureFlagArgs $ServiceName) "sc.exe failureflag")
}
Step $DataDir "folder access for $Account" {
  foreach ($x in @(@($InstallDir, "(OI)(CI)RX"), @($DataDir, "(OI)(CI)RX"), @((Join-Path $DataDir "data"), "(OI)(CI)M"), @((Split-Path -Parent (Get-HubDatabasePath $DataDir)), "(OI)(CI)M"), @($LogDir, "(OI)(CI)M"))) {
    if (Test-Path -LiteralPath $x[0]) { [void](Invoke-HubNative "icacls.exe" (Get-HubIcaclsGrantArgs $x[0] $Account $x[1]) "icacls") }
  }
  if ($TlsKeyPem -and (Test-Path -LiteralPath $TlsKeyPem)) { [void](Invoke-HubNative "icacls.exe" (Get-HubIcaclsGrantArgs $TlsKeyPem $Account "R") "icacls key") }
}

# 3. credentials saved by the console user
$dbFile = Get-HubDatabasePath $DataDir
Step $dbFile "hand saved credentials over to the service account" {
  $saved = @{}
  foreach ($kv in $envv) { $n, $v = $kv.Split([char]'=', 2); if ($n -eq "HHD_SERVICE") { continue }; $saved[$n] = [Environment]::GetEnvironmentVariable($n); [Environment]::SetEnvironmentVariable($n, $v) }
  Push-Location $AppDir
  try { $hr = Invoke-HubCapture $VenvPython @("-m", "hhd", "handoff"); Note "Credential hand-off$(if ($hr.Code) { " (exit code $($hr.Code))" }): $(($hr.Out | Select-Object -Last 1))" }
  finally { Pop-Location; foreach ($n in $saved.Keys) { [Environment]::SetEnvironmentVariable($n, $saved[$n]) } }
}

# 4. start and check
if ($DryRun) { Write-Host "Dry run finished." -ForegroundColor Yellow; exit 0 }
$since = Get-Date
Start-Service -Name $ServiceName
$c = Test-HubServiceConfig $ServiceName
$h = Test-HubServiceHosting $ServiceName $Port $LogDir $since $TimeoutSeconds
Write-Host ""
Write-Host "Status   : $ServiceName $($c.State), start $($c.StartType)$(if ($c.Delayed) { ' (Delayed)' }), recovery $(if ($c.Recovery) { 'restart' } else { 'none' }), $($c.Account)"
Write-Host "Port     : $Port $(if ($h.OwnsPort) { 'served by the service' } else { 'NOT served by the service' })"
Write-Host "Log      : $(if ($h.HostingLine) { $h.HostingLine } else { 'no Hosting: service= line yet' })"
$p = @($c.Problems) + @($h.Problems)
if ($p.Count) { foreach ($x in $p) { Write-Host "FAILED   : $x" -ForegroundColor Red }; exit 2 }
Write-Host "OK       : Nova Hub runs as the $ServiceName service (Hosting: service=True)." -ForegroundColor Green
exit 0
