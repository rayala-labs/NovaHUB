<#
.SYNOPSIS
  Restores a .hubbackup package (from this or another Nova Hub server) into this Hub. Run elevated on the Hub server.

.DESCRIPTION
  -DryRun prints the package version, schema, source host, per-table row counts and conflicts; nothing is written.
  Otherwise: stops the service, stages the package (older schemas are migrated, newer ones refused), writes the restored
  TLS certificate pair to <DataDir>\tls, then starts the service, which backs up the current database to
  <DataDir>\data\backups, swaps the restored files in and re-encrypts the credentials for its account. The passphrase goes to
  Python over stdin only. Same as Settings > Backup & restore > Import.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$File,
    [switch]$DryRun,
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'Nova Hub'),
    [string]$DataDir = (Join-Path $env:ProgramData 'NovaHub'),
    [string]$ServiceName = 'NovaHub'
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'NovaHub.Backup.ps1')
if (-not $PSBoundParameters.ContainsKey('DataDir')) { $DataDir = Get-HubDataDir $InstallDir $DataDir }
$File = (Resolve-Path -LiteralPath $File).ProviderPath
$pass = Read-HubPassphrase
try {
    if ($DryRun) {
        $code = Invoke-HubPython $InstallDir $DataDir @('restore', '--file', $File, '--dry-run') $pass
        if ($code -ne 0) { throw "Dry run failed (exit $code)." }
        return
    }
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $admin) { throw 'Run elevated (Administrator).' }
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne 'Stopped') { Stop-Service -Name $ServiceName -Force; $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60)) }
    $code = Invoke-HubPython $InstallDir $DataDir @('restore', '--file', $File, '--tls-dir', (Join-Path $DataDir 'tls')) $pass
} finally { $pass = $null }
if ($svc) { Start-Service -Name $ServiceName }
if ($code -ne 0) { throw "Restore failed (exit $code); nothing was changed." }
Write-Host 'Restore staged; the service applies it on start. Result: ' (Join-Path $DataDir 'data\restore\last.json') -ForegroundColor Green
