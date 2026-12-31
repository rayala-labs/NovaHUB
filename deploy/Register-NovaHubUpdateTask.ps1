<#
.SYNOPSIS
  Register the NovaHub Update scheduled task (one-time on an existing install).

.DESCRIPTION
  Mirrors what Install-NovaHub.ps1 registers on install/upgrade. Run elevated once on the Hub server
  so About › Updates can apply an installer from the package directory without a new Setup.exe first.
#>
[CmdletBinding()]
param(
  [string]$ServiceName = "NovaHub",
  [string]$InstallDir = (Join-Path $env:ProgramFiles "Nova Hub"),
  [string]$DataDir = "",
  [string]$PackageDir = "",
  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[0-9A-Fa-f]{40}$')]
  [string]$PublisherThumbprint
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run elevated." }

$sf = Join-Path $InstallDir "install.json"
if (-not (Test-Path -LiteralPath $sf)) { throw "No install.json at $sf" }
$st = Get-Content -LiteralPath $sf -Raw | ConvertFrom-Json
if (-not $DataDir) { $DataDir = [string]$st.DataDir }
if (-not $DataDir) { throw "DataDir missing." }
if (-not $PackageDir) { $PackageDir = Join-Path $InstallDir "packages" }

$svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
$k = Get-ItemProperty -Path $svcKey -ErrorAction Stop
$account = [string]$k.ObjectName
if (-not $account) { throw "Service account not found for $ServiceName" }

$req = Join-Path $DataDir "updates\requests"
New-Item -ItemType Directory -Path $req -Force | Out-Null
icacls.exe $req /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "${account}:(OI)(CI)M" /Q | Out-Null
if ($LASTEXITCODE) { throw "Could not secure the update request folder." }

$name = "$ServiceName Update"
$script = Join-Path $InstallDir "deploy\Apply-NovaHubUpdate.ps1"
if (-not (Test-Path -LiteralPath $script)) {
  $src = Join-Path $PSScriptRoot "Apply-NovaHubUpdate.ps1"
  if (-not (Test-Path -LiteralPath $src)) { throw "Apply-NovaHubUpdate.ps1 not found in InstallDir or next to this script." }
  New-Item -ItemType Directory -Path (Split-Path $script) -Force | Out-Null
  Copy-Item -LiteralPath $src -Destination $script -Force
}
$PublisherThumbprint = $PublisherThumbprint.ToUpperInvariant()
$arg = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`" -FromRequest -InstallDir `"$InstallDir`" -DataDir `"$DataDir`" -ServiceName `"$ServiceName`" -PackageDir `"$PackageDir`" -PublisherThumbprint `"$PublisherThumbprint`""
$act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $arg
$pr = New-ScheduledTaskPrincipal -UserId "S-1-5-18" -LogonType ServiceAccount -RunLevel Highest
$set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $name -TaskPath "\" -Action $act -Principal $pr -Settings $set -Description "Nova Hub: apply a corporate-signed installer chosen in About > Updates." -Force | Out-Null

$sid = (New-Object Security.Principal.NTAccount($account)).Translate([Security.Principal.SecurityIdentifier]).Value
$ace = "(A;;GRGX;;;$sid)"
$ts = New-Object -ComObject Schedule.Service
$ts.Connect()
$t = $ts.GetFolder("\").GetTask($name)
$sddl = $t.GetSecurityDescriptor(4)
if (-not $sddl.Contains($ace)) {
  if ($sddl -match '^(.*?D:[A-Z]*)((\([^)]*\))*)(.*)$') { $sddl = $Matches[1] + $Matches[2] + $ace + $Matches[4] }
  else { $sddl = "$sddl" + "D:$ace" }
  $t.SetSecurityDescriptor($sddl, 0)
}
Write-Host "Registered task: $name (service SID may start it)."
