<#
.SYNOPSIS
  Runs Nova Hub in a console (no service) for testing: python -m hhd serve. On the port of an installed
  NovaHub service it starts that service instead.

.DESCRIPTION
  Uses -Python (a venv or portable python.exe that has requirements.txt installed). Data, logs and config default to
  the repo's backend folder unless -ConfigPath/-DataDir are given. For production use Install-NovaHub.ps1.

.EXAMPLE
  .\deploy\Start-NovaHub.ps1 -Python D:\hhd\venv\Scripts\python.exe -Port 8091 -ConfigPath D:\hhd\appsettings.Local.json -DataDir D:\hhd\data -Background
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$Python,
  [int]$Port = 8443,
  [string]$AppDir = "",
  [string]$ConfigPath = "",
  [string]$DataDir = "",
  [string]$LogDir = "",
  [switch]$Background,
  [string]$ServiceName = "NovaHub"
)
$ErrorActionPreference = "Stop"
if (-not $AppDir) { $AppDir = Join-Path (Split-Path -Parent $PSScriptRoot) "backend"; if (-not (Test-Path (Join-Path $AppDir "hhd"))) { $AppDir = Join-Path (Split-Path -Parent $PSScriptRoot) "app" } }
if (-not (Test-Path -LiteralPath (Join-Path $AppDir "hhd\__main__.py"))) { throw "No hhd package under $AppDir (use -AppDir)." }
if (-not (Test-Path -LiteralPath $Python)) { throw "Not found: $Python" }
if ($ConfigPath) { $env:HHD_CONFIG = $ConfigPath }
if ($DataDir) { $env:HelpDesk__DataDirectory = $DataDir }
if ($LogDir) { $env:HelpDesk__LogDirectory = $LogDir }
# When the NovaHub service owns this port, start the service instead of a second (console) copy.
$svcPort = ""
try { $svcPort = @((Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name Environment -ErrorAction Stop).Environment | Where-Object { $_ -like "HHD_PORT=*" } | ForEach-Object { $_.Substring(9) }) | Select-Object -First 1 } catch { }
if ($svcPort -and [int]$svcPort -eq $Port) {
  $svc = Get-Service -Name $ServiceName
  if ($svc.Status -eq "Running") { Write-Host "Nova Hub already runs as the $ServiceName service on port $Port." -ForegroundColor Green; return }
  Write-Host "Port $Port belongs to the $ServiceName service; starting the service instead of a console copy." -ForegroundColor Cyan
  Start-Service -Name $ServiceName
  return
}
$env:HHD_PORT = "$Port"
Write-Host "Starting python -m hhd serve on http://0.0.0.0:$Port  (app: $AppDir)" -ForegroundColor Cyan
if ($Background) {
  $out = if ($LogDir) { $LogDir } else { Join-Path $AppDir "logs" }
  New-Item -ItemType Directory -Force -Path $out | Out-Null
  $p = Start-Process -FilePath $Python -ArgumentList @("-m", "hhd", "serve", "--port", "$Port") -WorkingDirectory $AppDir `
    -RedirectStandardOutput (Join-Path $out "console-stdout.log") -RedirectStandardError (Join-Path $out "console-stderr.log") -PassThru -WindowStyle Hidden
  Write-Host "PID $($p.Id)  logs: $out"
  $p.Id
}
else { Push-Location $AppDir; try { & $Python -m hhd serve --port $Port } finally { Pop-Location } }
