<#
.SYNOPSIS
  Imports history (sessions, UAG, vCenter, alarms) from a Horizon Reach Local.db into Nova Hub. Run on the Hub server.

.DESCRIPTION
  Runs  <InstallDir>\venv\Scripts\python.exe -m hhd import-reach --source <Local.db>  with the same settings as the service.
  Local.db is opened read-only and copied first; Horizon Reach and its files are never changed, and nothing else in the Reach
  folder (such as Serviceconfiguration.json) is read. The Hub database is backed up to <DataDir>\data\backups before any write.
  Objects are matched by the id inside Reach's path ids (pod GUID, pool / farm id), then by name, so run it after the Hub has
  polled Horizon once. Imported hours go to a separate table that is never purged automatically; the Hub's own hours win.
  Imported alarms are kept as history and never appear in the live alarm list. Re-running is safe: it re-reads only what is new.

.PARAMETER Source
  Full path to a copy of Horizon Reach's Local.db.
.PARAMETER DryRun
  Count what would be imported; write nothing.
.PARAMETER Zone
  How to read Reach's stored times. Reach stores UTC, so the default is 'UTC'. 'auto' is UTC plus a check against the file's
  change time (warns when they differ by more than 30 minutes). An IANA name (e.g. America/New_York) is still accepted.
.PARAMETER HistoryDays
  Import only the newest N days of history (default: everything in the file).
.PARAMETER Alarms
  episodes (default: raw rows plus one row per object, type and day), raw, or off.
.PARAMETER IncludeApps
  Per-application history (default on). Use -IncludeApps:$false to skip.
.PARAMETER Full
  Re-read every Reach row instead of only what is newer than the last import.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Source,
    [switch]$DryRun,
    [string]$Zone = 'UTC',
    [int]$HistoryDays = 0,
    [ValidateSet('episodes', 'raw', 'off')][string]$Alarms = 'episodes',
    [bool]$IncludeApps = $true,
    [switch]$Full,
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'Nova Hub'),
    [string]$DataDir = (Join-Path $env:ProgramData 'NovaHub')
)
$ErrorActionPreference = 'Stop'
if (-not $PSBoundParameters.ContainsKey('DataDir')) {
    $state = Join-Path $InstallDir 'install.json'
    if (Test-Path -LiteralPath $state) { try { $j = Get-Content -LiteralPath $state -Raw | ConvertFrom-Json; if ($j.DataDir) { $DataDir = $j.DataDir } } catch { } }
}
$exe = Join-Path $InstallDir 'venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw "Not found: $exe (use -InstallDir)." }
$Source = (Resolve-Path -LiteralPath $Source).ProviderPath

$args2 = @('-m', 'hhd', 'import-reach', '--source', $Source, '--zone', $Zone)
if ($DryRun) { $args2 += '--dry-run' }
if ($HistoryDays -gt 0) { $args2 += @('--history-days', "$HistoryDays") }
$args2 += @('--alarms', $Alarms)
if (-not $IncludeApps) { $args2 += '--no-include-apps' }
if ($Full) { $args2 += '--full' }
Push-Location -LiteralPath (Join-Path $InstallDir 'app')
try {
    $env:HHD_SERVICE = '1'
    $env:HHD_CONFIG = Join-Path $DataDir 'appsettings.Local.json'
    $env:HelpDesk__DataDirectory = Join-Path $DataDir 'data'
    & $exe @args2
    $code = $LASTEXITCODE
} finally {
    Pop-Location
    foreach ($n in 'HHD_SERVICE', 'HHD_CONFIG', 'HelpDesk__DataDirectory') { Remove-Item "Env:\$n" -ErrorAction SilentlyContinue }
}
switch ($code) {
    0 { }
    2 { throw 'Nothing imported: see the message above.' }
    default { throw "python -m hhd import-reach exited with code $code." }
}
