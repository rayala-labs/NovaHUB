<#
.SYNOPSIS
  Installs, upgrades, repairs, or removes the Nova Hub Relay Windows service.

.DESCRIPTION
  Requires an elevated local Administrator. Relay state and DPAPI-protected secrets remain under
  ProgramData during upgrades. The install and data trees are ACLed to SYSTEM, local Administrators,
  and the NovaHubRelay virtual service account only.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
  [string]$PackageDir = "",
  [string]$TrustedManifestSha256 = "",
  [string]$InstallDir = "$env:ProgramFiles\NovaHubRelay",
  [string]$DataDir = "$env:ProgramData\NovaHubRelay",
  [switch]$Uninstall,
  [switch]$KeepData
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$ServiceName = "NovaHubRelay"
$ServiceAccount = "NT SERVICE\$ServiceName"

function Assert-Administrator {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $p = New-Object Security.Principal.WindowsPrincipal($id)
  if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Nova Hub Relay setup requires an elevated local Administrator."
  }
}

function Invoke-Native([string]$File, [string[]]$Arguments, [string]$Label, [int[]]$Allowed = @(0)) {
  & $File @Arguments
  $code = $LASTEXITCODE
  if ($Allowed -notcontains $code) { throw "$Label failed with exit code $code." }
}

function Grant-RelayAcl([string]$Path, [string]$ServiceRights) {
  Invoke-Native "icacls.exe" @($Path, "/inheritance:r") "remove inherited ACLs"
  Invoke-Native "icacls.exe" @($Path, "/grant:r", "SYSTEM:(OI)(CI)F", "BUILTIN\Administrators:(OI)(CI)F",
    "${ServiceAccount}:(OI)(CI)$ServiceRights") "set Relay ACLs"
}

function Protect-RelayData([string]$Path, [string]$OwnerSid, [Security.Principal.IdentityReference]$Service = $null) {
  # Created with its final permissions. A folder that is already there is used only when an administrator owns it: a
  # standard user can create folders under ProgramData first and would keep rights on the enrollment code.
  $acl = New-Object Security.AccessControl.DirectorySecurity
  $acl.SetAccessRuleProtection($true, $false)
  $rules = @(@((New-Object Security.Principal.SecurityIdentifier "S-1-5-18"), "FullControl"),
    @((New-Object Security.Principal.SecurityIdentifier $OwnerSid), "FullControl"))
  if ($Service) { $rules += , @($Service, "Modify") }
  foreach ($r in $rules) {
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($r[0], $r[1], "ContainerInherit,ObjectInherit", "None", "Allow")))
  }
  [void][IO.Directory]::CreateDirectory($Path, $acl)
  $owner = [IO.Directory]::GetAccessControl($Path, "Owner").GetOwner([Security.Principal.SecurityIdentifier]).Value
  if (@("S-1-5-18", $OwnerSid) -notcontains $owner -or ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw "$Path was not created by an administrator. Check it, remove it and run setup again."
  }
  [IO.Directory]::SetAccessControl($Path, $acl)
}

function Stop-RelayService {
  $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
  if ($svc -and $svc.Status -ne "Stopped") {
    Stop-Service -Name $ServiceName -Force
    $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
  }
}

function Remove-RelayService {
  if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-RelayService
    Invoke-Native "sc.exe" @("delete", $ServiceName) "delete Relay service"
    for ($i = 0; $i -lt 30 -and (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue); $i++) {
      Start-Sleep -Milliseconds 250
    }
  }
}

function Copy-Tree([string]$Source, [string]$Destination) {
  New-Item -ItemType Directory -Path $Destination -Force | Out-Null
  Invoke-Native "robocopy.exe" @($Source, $Destination, "/MIR", "/NFL", "/NDL", "/NJH", "/NJS", "/NP",
    "/R:2", "/W:2", "/XD", "__pycache__", ".pytest_cache") "copy $Source" @(0,1,2,3,4,5,6,7)
}

function Install-ServiceHostFiles([string]$Release, [string]$Venv) {
  $site = Join-Path $Venv "Lib\site-packages"
  $exe = Join-Path $Venv "pythonservice.exe"
  if (-not (Test-Path -LiteralPath $exe)) {
    Copy-Item -LiteralPath (Join-Path $site "win32\pythonservice.exe") -Destination $exe -Force
  }
  foreach ($name in @("python312.dll", "python3.dll")) {
    Copy-Item -LiteralPath (Join-Path $Release "python\$name") -Destination $Venv -Force
  }
  foreach ($name in @("pywintypes312.dll", "pythoncom312.dll")) {
    Copy-Item -LiteralPath (Join-Path $site "pywin32_system32\$name") -Destination $Venv -Force
  }
}

Assert-Administrator
$InstallDir = [IO.Path]::GetFullPath($InstallDir)
$DataDir = [IO.Path]::GetFullPath($DataDir)

if ($Uninstall) {
  if ($PSCmdlet.ShouldProcess($ServiceName, "Remove Nova Hub Relay")) {
    Remove-RelayService
    if (Test-Path -LiteralPath $InstallDir) { Remove-Item -LiteralPath $InstallDir -Recurse -Force }
    if (-not $KeepData -and (Test-Path -LiteralPath $DataDir)) { Remove-Item -LiteralPath $DataDir -Recurse -Force }
  }
  return
}

if (-not $PackageDir) { throw "-PackageDir is required." }
$PackageDir = (Resolve-Path -LiteralPath $PackageDir).Path
$manifestPath = Join-Path $PackageDir "manifest.json"
if (-not (Test-Path -LiteralPath $manifestPath)) { throw "Relay package manifest is missing." }
if ($TrustedManifestSha256 -notmatch '^[0-9A-Fa-f]{64}$') {
  throw "-TrustedManifestSha256 from the signed Relay setup EXE is required."
}
$manifestHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $manifestPath).Hash
if ($manifestHash -cne $TrustedManifestSha256.ToUpperInvariant()) { throw "Relay package manifest is not trusted." }
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ("$($manifest.product)" -ne "Nova Hub Relay" -or -not "$($manifest.version)") {
  throw "This is not a Nova Hub Relay package."
}
$expected = @{}
$rootPrefix = $PackageDir.TrimEnd('\') + "\"
foreach ($entry in @($manifest.files)) {
  $relative = "$($entry.path)"
  if (-not $relative -or [IO.Path]::IsPathRooted($relative) -or $relative -match '(^|[\\/])\.\.([\\/]|$)' -or "$($entry.sha256)" -notmatch '^[0-9A-Fa-f]{64}$') {
    throw "Relay package manifest contains an invalid file entry."
  }
  $full = [IO.Path]::GetFullPath((Join-Path $PackageDir $relative))
  if (-not $full.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $full -PathType Leaf)) {
    throw "Relay package file is missing or outside the package: $relative"
  }
  if ((Get-FileHash -Algorithm SHA256 -LiteralPath $full).Hash -cne "$($entry.sha256)".ToUpperInvariant()) {
    throw "Relay package file hash does not match: $relative"
  }
  $expected[$relative.ToLowerInvariant()] = $true
}
$actual = @(Get-ChildItem -LiteralPath $PackageDir -Recurse -File | Where-Object { $_.FullName -cne $manifestPath } |
  ForEach-Object { $_.FullName.Substring($PackageDir.Length + 1).ToLowerInvariant() })
if ($actual.Count -ne $expected.Count -or @($actual | Where-Object { -not $expected.ContainsKey($_) }).Count) {
  throw "Relay package contains files that are not covered by the trusted manifest."
}
foreach ($required in @("app\hhd\relay\runner.py", "python\python.exe", "wheelhouse")) {
  if (-not (Test-Path -LiteralPath (Join-Path $PackageDir $required))) { throw "Relay package is missing $required." }
}

$releaseName = "$($manifest.version)-$($manifest.commit)"
$release = Join-Path $InstallDir "releases\$releaseName"
$venv = Join-Path $release "venv"
$vpy = Join-Path $venv "Scripts\python.exe"
$app = Join-Path $release "app"

if ($PSCmdlet.ShouldProcess($InstallDir, "Install Nova Hub Relay $($manifest.version)")) {
  Stop-RelayService
  New-Item -ItemType Directory -Path $release -Force | Out-Null
  Protect-RelayData $DataDir "S-1-5-32-544"
  Copy-Tree (Join-Path $PackageDir "python") (Join-Path $release "python")
  Copy-Tree (Join-Path $PackageDir "app") $app
  if (Test-Path -LiteralPath $venv) { Remove-Item -LiteralPath $venv -Recurse -Force }
  Invoke-Native (Join-Path $release "python\python.exe") @("-m", "venv", $venv) "create Relay virtual environment"
  Invoke-Native $vpy @("-m", "pip", "install", "--disable-pip-version-check", "--no-index",
    "--find-links", (Join-Path $PackageDir "wheelhouse"), "-r", (Join-Path $app "requirements.txt"),
    "-r", (Join-Path $app "requirements-service.txt")) "install Relay dependencies"
  Push-Location $app
  try { Invoke-Native $vpy @("-c", "import hhd.relay.runner, hhd.relay.winservice; print('Relay imports ok')") "Relay import check" }
  finally { Pop-Location }

  $verb = if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) { "update" } else { "install" }
  $env:PYTHONPATH = $app
  Push-Location $app
  try { Invoke-Native $vpy @("-m", "hhd.relay.winservice", "--startup", "delayed", $verb) "register Relay service" }
  finally { Pop-Location; Remove-Item Env:\PYTHONPATH -ErrorAction SilentlyContinue }
  Install-ServiceHostFiles $release $venv

  $serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
  Set-ItemProperty -Path "$serviceKey\PythonClass" -Name "(default)" -Value "$app\hhd\relay\winservice.NovaHubRelayService"
  New-ItemProperty -Path $serviceKey -Name "Environment" -PropertyType MultiString -Value @(
    "HHD_RELAY_DATA=$DataDir", "PYTHONHOME=$(Join-Path $release 'python')",
    "PYTHONPATH=$app;$(Join-Path $venv 'Lib\site-packages');$(Join-Path $venv 'Lib\site-packages\win32');$(Join-Path $venv 'Lib\site-packages\win32\lib')",
    "PYTHONDONTWRITEBYTECODE=1", "PYTHONUTF8=1"
  ) -Force | Out-Null
  Invoke-Native "sc.exe" @("config", $ServiceName, "obj=", $ServiceAccount, "start=", "delayed-auto") "configure Relay service account"
  Invoke-Native "sc.exe" @("sidtype", $ServiceName, "unrestricted") "enable Relay service SID"
  Invoke-Native "sc.exe" @("failure", $ServiceName, "reset=", "86400", "actions=", "restart/10000/restart/30000/restart/120000") "configure Relay recovery"
  Invoke-Native "sc.exe" @("failureflag", $ServiceName, "1") "enable Relay recovery"

  Grant-RelayAcl $InstallDir "RX"
  Protect-RelayData $DataDir "S-1-5-32-544" (New-Object Security.Principal.NTAccount $ServiceAccount)
  [IO.File]::WriteAllText((Join-Path $InstallDir "current.json"), ($manifest | ConvertTo-Json -Depth 5),
    (New-Object Text.UTF8Encoding($false)))
  [IO.File]::WriteAllText((Join-Path $InstallDir "NovaHubRelay.cmd"),
    "@echo off`r`nsetlocal`r`nset `"PYTHONPATH=$app`"`r`nset `"PYTHONSAFEPATH=1`"`r`n`"$vpy`" -m hhd.relay.runner --data-dir `"$DataDir`" %*`r`nexit /b %ERRORLEVEL%`r`n",
    (New-Object Text.ASCIIEncoding))
  Start-Service -Name $ServiceName
  Write-Host "Nova Hub Relay $($manifest.version) installed." -ForegroundColor Green
  Write-Host "Enroll from an elevated prompt: `"$InstallDir\NovaHubRelay.cmd`" enroll --hub https://your-hub:9443  (Create code in the Hub shows the full command)"
}
