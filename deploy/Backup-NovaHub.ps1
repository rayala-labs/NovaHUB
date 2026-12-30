<#
.SYNOPSIS
  Backs up this Nova Hub to one .hubbackup package (database, settings, saved credentials, TLS certificate). Run on the Hub server.

.DESCRIPTION
  Runs  <InstallDir>\venv\Scripts\python.exe -m hhd backup --out <file>  with the same settings as the service. The database
  copy uses the SQLite backup API, so the service can keep running. Saved credentials are re-encrypted with the passphrase,
  which is sent to Python over stdin only (never in arguments, logs or files). Same as Settings > Backup & restore > Export.
  Credentials saved by the service account can only be read by the service: when the console can't read them, the package
  lists them as unreadable; use Export in the web app for a complete package.

.PARAMETER OutFile
  Package to write (default: .\NovaHub-<host>-<yyyyMMdd-HHmm>.hubbackup).
#>
[CmdletBinding()]
param(
    [string]$OutFile,
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'Nova Hub'),
    [string]$DataDir = (Join-Path $env:ProgramData 'NovaHub')
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'NovaHub.Backup.ps1')
if (-not $PSBoundParameters.ContainsKey('DataDir')) { $DataDir = Get-HubDataDir $InstallDir $DataDir }
if (-not $OutFile) { $OutFile = Join-Path (Get-Location) ("NovaHub-{0}-{1}.hubbackup" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmm')) }
$OutFile = [IO.Path]::GetFullPath($OutFile)
$pass = Read-HubPassphrase -Confirm
try {
    $code = Invoke-HubPython $InstallDir $DataDir @('backup', '--out', $OutFile) $pass
} finally { $pass = $null }
if ($code -ne 0) { throw "python -m hhd backup exited with code $code." }
Write-Host "Backup: $OutFile" -ForegroundColor Green
