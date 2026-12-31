<#
.SYNOPSIS
  Manual purge of old Nova Hub data. Nothing is purged automatically; this is the only way besides
  Settings > Backup & restore > Data retention.

.DESCRIPTION
  -List shows rows, oldest and newest per data set. With -Set and -Before or -OlderThanDays it counts the rows that would go
  (dry run). Add -Apply to delete them: the Hub database is copied to <DataDir>\data\backups\hub-before-purge-<time>.db
  first and the purge is written to the audit log. Open alarms are never purged. Run as an administrator on the Hub server.

.EXAMPLE
  .\Purge-NovaHubData.ps1 -List
  .\Purge-NovaHubData.ps1 -Set metric_hourly -OlderThanDays 730
  .\Purge-NovaHubData.ps1 -Set reach_hourly -Before 2024-01-01 -Apply
#>
[CmdletBinding(DefaultParameterSetName = "List")]
param(
  [Parameter(ParameterSetName = "List")][switch]$List,
  [Parameter(ParameterSetName = "Purge", Mandatory = $true)][string]$Set,
  [Parameter(ParameterSetName = "Purge")][string]$Before = "",
  [Parameter(ParameterSetName = "Purge")][int]$OlderThanDays = 0,
  [Parameter(ParameterSetName = "Purge")][switch]$Apply,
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
if ($PSCmdlet.ParameterSetName -eq "Purge" -and -not $Before -and $OlderThanDays -lt 1) { throw "Give -Before yyyy-mm-dd or -OlderThanDays N." }

$env:HHD_CONFIG = Join-Path $DataDir "appsettings.Local.json"
$env:HelpDesk__DataDirectory = Join-Path $DataDir "data"
$env:HelpDesk__LogDirectory = if ($st -and $st.PSObject.Properties["LogDir"] -and $st.LogDir) { "$($st.LogDir)" } else { Join-Path $DataDir "logs" }
Push-Location (Join-Path $InstallDir "app")
try {
$argv = @("-m", "hhd", "purge")
if ($PSCmdlet.ParameterSetName -eq "List") { $argv += "--list" }
else {
  $argv += @("--set", $Set)
  if ($Before) { $argv += @("--before", $Before) } else { $argv += @("--older-than-days", "$OlderThanDays") }
  if ($Apply) {
    $n = (& $py @($argv) | Out-String | ConvertFrom-Json).rows
    if (-not $n) { Write-Host "Nothing older than that in $Set."; return }
    $ok = Read-Host "Delete $n row(s) from $Set? The database is backed up first. Type YES to continue"
    if ($ok -cne "YES") { Write-Host "Nothing changed."; return }
    $argv += "--apply"
  }
}
& $py @argv
$code = $LASTEXITCODE
}
finally { Pop-Location }
exit $code
