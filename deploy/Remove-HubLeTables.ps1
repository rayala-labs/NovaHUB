<#
.SYNOPSIS
  Remove the continuous-test data: drop only the le_* tables from the Hub database.

.DESCRIPTION
  Without -Apply: row counts per LE table, nothing changed. With -Apply: hub.db is copied to hub.db.pre-le-drop-<time> first, then
  le_settings, le_tests, le_runs, le_sessions, le_events, le_schedules and le_actions are dropped. Nothing else in hub.db is touched and
  nothing is sent to LE or Monitoring. Stop the NovaHub service first. Run as an administrator on the Hub server.

.EXAMPLE
  .\Remove-HubLeTables.ps1
  .\Remove-HubLeTables.ps1 -Apply
#>
param(
  [switch]$Apply,
  [string]$InstallDir = (Join-Path $env:ProgramFiles "Nova Hub"),
  [string]$DataDir = ""
)
$ErrorActionPreference = "Stop"
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run this from an elevated PowerShell (Run as administrator)." }
$sf = Join-Path $InstallDir "install.json"
$st = $null
if (Test-Path -LiteralPath $sf) { $st = Get-Content -LiteralPath $sf -Raw | ConvertFrom-Json }
if (-not $DataDir) { $DataDir = if ($st -and $st.DataDir) { "$($st.DataDir)" } else { Join-Path $env:ProgramData "NovaHub" } }
$py = Join-Path $InstallDir "venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $py)) { throw "Not found: $py (use -InstallDir)." }
if ($Apply) {
  $svc = Get-Service -Name NovaHub -ErrorAction SilentlyContinue
  if ($svc -and $svc.Status -ne "Stopped") { throw "Stop the NovaHub service first (Stop-Service NovaHub)." }
}

$env:HHD_CONFIG = Join-Path $DataDir "appsettings.Local.json"
$env:HelpDesk__DataDirectory = Join-Path $DataDir "data"
$env:HelpDesk__LogDirectory = if ($st -and $st.PSObject.Properties["LogDir"] -and $st.LogDir) { "$($st.LogDir)" } else { Join-Path $DataDir "logs" }
Push-Location (Join-Path $InstallDir "app")
try {
  if ($Apply) { & $py -m hhd le-drop --apply } else { & $py -m hhd le-drop }
  $code = $LASTEXITCODE
}
finally { Pop-Location }
exit $code
