<#
.SYNOPSIS
  Installs, upgrades or removes Nova Hub (Python/FastAPI) as a Windows service.

.DESCRIPTION
  Lays down a private copy of Python, an offline virtual environment built from the wheelhouse, and the app, then
  registers a Windows service that starts automatically and restarts on failure. Nothing is installed system-wide
  (no Python on PATH, no MSI), and nothing here talks to Horizon.

  Package layout (output of Build-NovaHubPackage.ps1):
    <PackageDir>\python\       portable CPython 3.12 (python.exe, Lib, DLLs)  - or pass -PythonDir
    <PackageDir>\wheelhouse\   *.whl for win_amd64 / cp312 (offline pip install)
    <PackageDir>\app\          hhd\, collectors\, wwwroot\, appsettings.json, appsettings.Production.json, requirements*.txt
    <PackageDir>\tools\nssm.exe   optional; preferred service host when present (or pass -NssmPath)
    <PackageDir>\deploy\       these scripts (copied to <InstallDir>\deploy for later upgrade, uninstall and password resets)

  Installed layout (defaults):
    <InstallDir>\releases\<yyyyMMdd-HHmmss>-<version>\{python,venv,app}   one folder per version (the running one + the previous one)
    <InstallDir>\python  <InstallDir>\venv  <InstallDir>\app          links (junctions) to the running release; -Upgrade builds the
                                                                     new release first, then re-points them; rollback re-points back
    <InstallDir>\deploy  <InstallDir>\install.json                  scripts and the install settings (no secrets)
    <DataDir>\appsettings.Local.json   machine config (kept on -Upgrade and -Uninstall)
    <DataDir>\data                     SQLite stores (alarms, components, history, app users)
    <DataDir>\backups                  database copy taken before every -Upgrade (last 5 kept)
    <DataDir>\tls                      PEM pair written by -TlsThumbprint / -SelfSignedTls
    <LogDir>                           daily logs (and service stdout/stderr under NSSM); the newest 5 setup, certificate-change
                                       and rotated service logs are kept

  DataDir can be on any drive (for example D:\NovaHub). -Upgrade and -Uninstall read DataDir, LogDir, Port,
  BindAddress and the TLS files from <InstallDir>\install.json (or, for older installs, from the service's
  environment), so they don't need to be passed again; pass one only to change it.

  HTTPS: -TlsCertPem/-TlsKeyPem (existing PEM files), -TlsThumbprint (a certificate with an exportable RSA key in
  Cert:\LocalMachine\My) or -SelfSignedTls (creates one there for this server's names).

  Service host: NSSM when found, otherwise pywin32 (hhd.winservice). Choose with -ServiceHost.
  Service account: always the virtual account NT SERVICE\<ServiceName> (no password, no domain). Domain/AD sign-in,
  service accounts and credential sets are configured later inside Nova Hub. -ServiceAccount is only for silent
  installs that must use a gMSA ('CORP\svc-hhd$'); accounts that need a password are refused.

  Every native call (sc.exe, icacls, robocopy, python) is checked and stops the run on failure. A failed install is
  rolled back: only what this run created is removed (service, Apps & features entry, shortcut, firewall rule,
  certificate, program folder); the data folder is always kept.

  Every change supports -WhatIf. A real run needs an elevated PowerShell; -WhatIf does not.
  -NoService lays down the files, venv and config only (no service, ACLs, firewall or registry), runs without
  elevation, and is meant for test copies started with deploy\Start-NovaHub.ps1.

.EXAMPLE
  .\deploy\Install-NovaHub.ps1 -PackageDir D:\hhd-package -Port 8443 -WhatIf
.EXAMPLE
  .\deploy\Install-NovaHub.ps1 -PackageDir D:\hhd-package -ServiceAccount 'CORP\svc-hhd$' -Port 8443 -TlsCertPem C:\certs\hhd.pem -TlsKeyPem C:\certs\hhd.key
.EXAMPLE
  .\deploy\Install-NovaHub.ps1 -Upgrade -PackageDir D:\hhd-package-new
  .\deploy\Install-NovaHub.ps1 -Uninstall              # keeps DataDir
  .\deploy\Install-NovaHub.ps1 -Uninstall -RemoveData
#>
[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = "Install")]
param(
  [Parameter(ParameterSetName = "Upgrade", Mandatory = $true)][switch]$Upgrade,
  [Parameter(ParameterSetName = "Uninstall", Mandatory = $true)][switch]$Uninstall,

  [Parameter(ParameterSetName = "Install")][Parameter(ParameterSetName = "Upgrade")]
  [string]$PackageDir = "",
  [Parameter(ParameterSetName = "Install")][Parameter(ParameterSetName = "Upgrade")]
  [string]$PythonDir = "",

  [string]$InstallDir = (Join-Path $env:ProgramFiles "Nova Hub"),
  [string]$DataDir = (Join-Path $env:ProgramData "NovaHub"),
  # Folder for hub.db (install only; an upgrade keeps the configured path). Empty: <DataDir>\data.
  [Parameter(ParameterSetName = "Install")][string]$DatabaseDir = "",
  [string]$LogDir = "",

  [string]$ServiceName = "NovaHub",
  [string]$DisplayName = "Nova Hub",

  [ValidateRange(1, 65535)][int]$Port = 8443,
  [string]$BindAddress = "0.0.0.0",
  [string]$TlsCertPem = "",
  [string]$TlsKeyPem = "",
  [string]$TlsThumbprint = "",
  [switch]$SelfSignedTls,
  [string[]]$TlsDnsName = @(),

  [string]$ServiceAccount = "",

  [ValidateSet("Auto", "Nssm", "Pywin32")][string]$ServiceHost = "Auto",
  [string]$NssmPath = "",

  [string[]]$FirewallRemoteAddress = @("Any"),
  [switch]$NoFirewall,
  [switch]$NoStart,
  [int]$HealthTimeoutSeconds = 60,
  [switch]$NoService,
  # -Upgrade of a Hub that ran without the service (console or -NoService): registers and starts the service.
  [Parameter(ParameterSetName = "Upgrade")][switch]$AddService,

  [Parameter(ParameterSetName = "Uninstall")][switch]$RemoveData,

  # Switch back to the previous release (or -To <release folder name>); -RestoreDatabase also puts back the database
  # copy taken before the upgrade to the release being left.
  [Parameter(ParameterSetName = "Rollback", Mandatory = $true)][switch]$Rollback,
  [Parameter(ParameterSetName = "Rollback")][string]$To = "",
  [Parameter(ParameterSetName = "Rollback")][switch]$RestoreDatabase,
  # Upgrade drill only (deploy\tools\Test-HubUpgradeDrill.ps1): fail right after the switch to prove the rollback.
  [Parameter(ParameterSetName = "Upgrade")][switch]$DrillFailAfterSwitch
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$DryRun = [bool]$WhatIfPreference
. (Join-Path $PSScriptRoot "NovaHub.Setup.ps1")
$Action = if ($Upgrade) { "Upgrade" } elseif ($Uninstall) { "Uninstall" } elseif ($Rollback) { "Rollback" } else { "Install" }
$StateName = "install.json"
$ArpKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$ServiceName"
$StartMenuLink = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\$DisplayName.url"

function Read-PriorInstall {
  # Settings of the existing install: <InstallDir>\install.json, else the service's Environment value (older installs).
  $p = @{}
  $f = Join-Path $InstallDir $StateName
  if (Test-Path -LiteralPath $f) {
    try { (Get-Content -LiteralPath $f -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $p[$_.Name] = $_.Value } } catch { Write-Warning "Could not read ${f}: $_" }
    if ($p.Count) { $p["Source"] = $f; return $p }
  }
  $envv = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name Environment -ErrorAction SilentlyContinue)
  if ($envv) {
    foreach ($l in @($envv.Environment)) {
      $kv = "$l".Split([char]'=', 2); if ($kv.Count -lt 2) { continue }
      switch ($kv[0]) {
        "HHD_CONFIG" { $p["DataDir"] = Split-Path -Parent $kv[1] }
        "HelpDesk__LogDirectory" { $p["LogDir"] = $kv[1] }
        "HHD_PORT" { $p["Port"] = [int]$kv[1] }
        "HHD_HOST" { $p["BindAddress"] = $kv[1] }
        "HHD_TLS_CERT" { $p["TlsCertPem"] = $kv[1] }
        "HHD_TLS_KEY" { $p["TlsKeyPem"] = $kv[1] }
      }
    }
    if ($p.Count) { $p["Source"] = "service environment" }
  }
  return $p
}

$Prior = @{}
if ($Action -ne "Install") {
  $Prior = Read-PriorInstall
  # An upgrade keeps a CA-issued certificate (Settings > Certificate) instead of replacing it with a self-signed one.
  if ($SelfSignedTls -and $Prior["TlsCertPem"] -and (Test-Path -LiteralPath "$($Prior['TlsCertPem'])") -and ((Test-HubPemSelfSigned "$($Prior['TlsCertPem'])") -eq $false)) {
    Write-Warning "Keeping the CA-issued certificate $($Prior['TlsCertPem']); -SelfSignedTls is ignored. Change it in Settings > Certificate."
    $SelfSignedTls = [switch]$false
  }
  $newTls = $TlsThumbprint -or $SelfSignedTls -or $PSBoundParameters.ContainsKey("TlsCertPem")
  foreach ($n in @("DataDir", "LogDir", "Port", "BindAddress", "TlsCertPem", "TlsKeyPem")) {
    if ($newTls -and $n -like "Tls*") { continue }
    if (-not $PSBoundParameters.ContainsKey($n) -and $Prior.ContainsKey($n) -and "$($Prior[$n])") { Set-Variable -Name $n -Value $Prior[$n] }
  }
  if (-not $PSBoundParameters.ContainsKey("NoService") -and $Prior.ContainsKey("NoService") -and $Prior["NoService"]) { $NoService = [switch]$true }
}
if ($AddService) { $NoService = [switch]$false }
if (-not $LogDir) { $LogDir = Join-Path $DataDir "logs" }
$LocalConfigName = "appsettings.Local.json"
$PyHome = Join-Path $InstallDir "python"
$Venv = Join-Path $InstallDir "venv"
$AppDir = Join-Path $InstallDir "app"
$VenvPython = Join-Path $Venv "Scripts\python.exe"
$ReleasesDir = Join-Path $InstallDir "releases"
$CfgPath = Join-Path $DataDir $LocalConfigName
$Script:HostKind = "Nssm"
$Script:Plan = New-Object System.Collections.Generic.List[string]

function Write-Step([string]$t) { Write-Host "==> $t" -ForegroundColor Cyan }
function Write-Note([string]$t) { Write-Host "    $t" }
function Do-Step([string]$target, [string]$what, [scriptblock]$body) {
  $Script:Plan.Add("$what -> $target")
  if ($PSCmdlet.ShouldProcess($target, $what)) { & $body }
}
function Test-IsAdmin {
  $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Get-Account { return (Resolve-HubServiceAccount $ServiceName $ServiceAccount) }
function Invoke-Native([string]$exe, [string[]]$argv, [string]$what) {
  Do-Step $ServiceName "$what" { [void](Invoke-HubNative $exe $argv $what) }
}
function Add-Journal([string]$kind, [string]$target) { if (-not $DryRun -and $Action -eq "Install") { Add-HubJournal $kind $target } }

function Resolve-Package {
  $dir = $PackageDir
  if (-not $dir) { $dir = Split-Path -Parent $PSScriptRoot }
  if (-not (Test-Path -LiteralPath $dir)) { throw "Package folder not found: $dir" }
  $dir = (Resolve-Path -LiteralPath $dir).Path
  foreach ($need in @("app\hhd\__main__.py", "app\requirements.txt", "wheelhouse")) {
    if (-not (Test-Path -LiteralPath (Join-Path $dir $need))) { throw "The package at $dir is missing $need. Build it with deploy\Build-NovaHubPackage.ps1." }
  }
  if (-not (Test-Path -LiteralPath (Join-Path $dir "app\wwwroot\index.html"))) { throw "The package at $dir has no app\wwwroot\index.html (web UI not built)." }
  $py = $PythonDir
  if (-not $py) { $py = Join-Path $dir "python" }
  if (-not (Test-Path -LiteralPath (Join-Path $py "python.exe"))) { throw "No python.exe in $py. Pass -PythonDir with a portable CPython 3.12 folder." }
  $vr = Invoke-HubCapture (Join-Path $py "python.exe") @("-c", "import sys,venv;print('%d.%d' % sys.version_info[:2])")
  $ver = ($vr.Out -join ' ')
  if ($vr.Code -ne 0 -or "$ver".Trim() -ne "3.12") { throw "Python in $py must be 3.12 with the venv module (got: $ver)." }
  $wheels = @(Get-ChildItem -LiteralPath (Join-Path $dir "wheelhouse") -Filter *.whl)
  if ($wheels.Count -lt 10) { throw "The wheelhouse in $dir has only $($wheels.Count) wheels; rebuild the package." }
  return @{ Dir = $dir; Python = (Resolve-Path -LiteralPath $py).Path; Wheels = $wheels.Count }
}

function Get-InstalledServiceHost {
  $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
  if (-not (Test-Path -LiteralPath $key)) { return $null }
  $image = "$((Get-ItemProperty -Path $key -Name ImagePath -ErrorAction Stop).ImagePath)"
  $exe = Get-HubServiceExePath $image
  $pythonClass = Get-ItemProperty -Path "$key\PythonClass" -ErrorAction SilentlyContinue
  $nssmParams = Get-ItemProperty -Path "$key\Parameters" -ErrorAction SilentlyContinue
  if ($exe -and (Split-Path -Leaf $exe) -ieq "pythonservice.exe") {
    return @{ Kind = "Pywin32"; Nssm = $null }
  }
  if ($nssmParams -and $nssmParams.PSObject.Properties["Application"]) {
    if (-not $exe -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) {
      throw "The installed NSSM service host is missing ($exe). Repair the service before upgrading."
    }
    return @{ Kind = "Nssm"; Nssm = $exe }
  }
  if ($pythonClass) { return @{ Kind = "Pywin32"; Nssm = $null } }
  throw "Cannot identify the installed service host from $key. Repair the service before upgrading; host migration is not automatic."
}

function Resolve-Host([string]$pkgDir, [string]$requiredKind = "", [string]$installedNssm = "") {
  if ($requiredKind) {
    if ($ServiceHost -ne "Auto" -and $ServiceHost -ne $requiredKind) {
      throw "The installed service uses $requiredKind; automatic migration to $ServiceHost is not supported. Keep -ServiceHost Auto/$requiredKind or reinstall explicitly."
    }
    if ($requiredKind -eq "Pywin32") {
      if ($pkgDir -and -not (Get-ChildItem -LiteralPath (Join-Path $pkgDir "wheelhouse") -Filter "pywin32-*.whl" -ErrorAction SilentlyContinue)) {
        throw "The installed service uses pywin32, but the package has no pywin32 wheel."
      }
      return @{ Kind = "Pywin32"; Nssm = $null }
    }
    if ($requiredKind -eq "Nssm") {
      if (-not $installedNssm -or -not (Test-Path -LiteralPath $installedNssm -PathType Leaf)) {
        throw "The installed NSSM service host is missing ($installedNssm). Repair the service before upgrading."
      }
      return @{ Kind = "Nssm"; Nssm = $installedNssm }
    }
    throw "Unsupported installed service host: $requiredKind"
  }
  $nssm = $NssmPath
  if (-not $nssm -and $pkgDir) { $c = Join-Path $pkgDir "tools\nssm.exe"; if (Test-Path -LiteralPath $c) { $nssm = $c } }
  if (-not $nssm) { $c = Get-Command nssm.exe -ErrorAction SilentlyContinue; if ($c) { $nssm = $c.Source } }
  if ($ServiceHost -eq "Nssm" -and -not $nssm) { throw "-ServiceHost Nssm: nssm.exe not found. Pass -NssmPath or put it in <PackageDir>\tools." }
  if ($ServiceHost -eq "Pywin32" -or -not $nssm) {
    if ($pkgDir -and -not (Get-ChildItem -LiteralPath (Join-Path $pkgDir "wheelhouse") -Filter "pywin32-*.whl" -ErrorAction SilentlyContinue)) {
      throw "No NSSM and no pywin32 wheel in the wheelhouse; add one of them to the package."
    }
    return @{ Kind = "Pywin32"; Nssm = $null }
  }
  return @{ Kind = "Nssm"; Nssm = $nssm }
}

function Ensure-Folder([string]$p) {
  if (Test-Path -LiteralPath $p) { return }
  # Journal the highest missing parent too, so a rollback leaves no empty folders behind.
  $top = $p; $up = Split-Path -Parent $p
  while ($up -and -not (Test-Path -LiteralPath $up)) { $top = $up; $up = Split-Path -Parent $up }
  Do-Step $p "create folder" { New-Item -ItemType Directory -Path $p -Force | Out-Null; Add-Journal "folder" $top }
}
function Mirror([string]$from, [string]$to, [string[]]$exclude = @()) {
  Ensure-Folder $to
  Do-Step $to "mirror from $from" {
    $xd = @("__pycache__") ; $argv = @($from.TrimEnd('\'), $to.TrimEnd('\'), "/MIR", "/NFL", "/NDL", "/NJH", "/NJS", "/NP", "/R:2", "/W:2", "/XD") + $xd
    if ($exclude.Count) { $argv += "/XF"; $argv += $exclude }
    [void](Invoke-HubNative "robocopy.exe" $argv "robocopy $from -> $to" @(0, 1, 2, 3, 4, 5, 6, 7))
  }
}

function Build-Venv([string]$pkgDir, [string]$hostKind, [string]$root = $InstallDir) {
  # Builds <root>\venv from <root>\python for <root>\app (root = a releases\ folder). A staged release only gets an
  # import check: the full "hhd check" opens the data folder, so it runs after the switch (Invoke-HubConfigCheck).
  $py = Join-Path $root "python"; $venv = Join-Path $root "venv"; $app = Join-Path $root "app"; $vpy = Join-Path $venv "Scripts\python.exe"
  if (Test-Path -LiteralPath $venv) { Do-Step $venv "remove old virtual environment" { Remove-HubFolder $venv $InstallDir } }
  Do-Step $venv "python -m venv (from $py)" { [void](Invoke-HubNative (Join-Path $py "python.exe") @("-m", "venv", $venv) "python -m venv") }
  $req = @("-r", (Join-Path $app "requirements.txt"))
  if ($hostKind -eq "Pywin32") { $req += @("-r", (Join-Path $app "requirements-service.txt")) }
  Do-Step $venv "pip install --no-index from $(Join-Path $pkgDir 'wheelhouse')" {
    [void](Invoke-HubNative $vpy (@("-m", "pip", "install", "--disable-pip-version-check", "--no-index", "--find-links", (Join-Path $pkgDir "wheelhouse")) + $req) "offline pip install")
  }
  Do-Step $venv "import check (python -c import hhd.app)" {
    Push-Location $app
    try { [void](Invoke-HubNative $vpy @("-c", "import hhd.app, hhd.context; print('imports ok')") "import check") }
    finally { Pop-Location }
  }
}

function Invoke-HubConfigCheck {
  Do-Step $Venv "self-check (python -m hhd check)" {
    Push-Location $AppDir
    try { $env:HHD_CONFIG = $CfgPath; [void](Invoke-HubNative $VenvPython @("-m", "hhd", "check") "hhd check") }
    finally { Pop-Location; Remove-Item Env:\HHD_CONFIG -ErrorAction SilentlyContinue }
  }
}

function Get-PackageInfo($pkg) {
  $man = $null
  $mf = Join-Path $pkg.Dir "manifest.json"
  if (Test-Path -LiteralPath $mf) { try { $man = Get-Content -LiteralPath $mf -Raw | ConvertFrom-Json } catch { } }
  return @{ Version = $(if ($man -and $man.PSObject.Properties["version"]) { "$($man.version)" } else { "" }); Commit = $(if ($man) { "$($man.commit)" } else { "" }) }
}

function New-HubRelease($pkg, $hst) {
  # The new version, complete, in its own releases\ folder. Nothing the running version uses is touched.
  $pi = Get-PackageInfo $pkg
  $releaseName = "{0}-{1}" -f (Get-Date -Format "yyyyMMdd-HHmmssfff"), $(if ($pi.Version) { $pi.Version } else { "dev" })
  $rel = Join-Path $ReleasesDir $releaseName
  for ($i = 2; Test-Path -LiteralPath $rel; $i++) { $rel = Join-Path $ReleasesDir "$releaseName-$i" }
  $Script:StagingDir = $rel
  Ensure-Folder $rel
  Mirror $pkg.Python (Join-Path $rel "python")
  Mirror (Join-Path $pkg.Dir "app") (Join-Path $rel "app") @($LocalConfigName)
  $lc = Join-Path $AppDir $LocalConfigName
  if (Test-Path -LiteralPath $lc) { Do-Step (Join-Path $rel "app") "keep $LocalConfigName from the running version" { Copy-Item -LiteralPath $lc -Destination (Join-Path $rel "app") -Force } }
  Build-Venv $pkg.Dir $hst.Kind $rel
  Do-Step (Join-Path $rel "release.json") "write release info (version $($pi.Version))" { Write-HubReleaseInfo $rel @{ Version = $pi.Version; Commit = $pi.Commit; CreatedAt = (Get-Date).ToString("o") } }
  Write-Note "Staged: $rel"
  return $rel
}

function Set-ServiceImageOnLinks {
  # The service starts through <InstallDir>\venv (a link), so switching or rolling back never re-registers it.
  if ($DryRun -or $NoService) { return }
  $ip = "$((Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name ImagePath -ErrorAction SilentlyContinue).ImagePath)"
  $exe = Get-HubServiceExePath $ip
  $linked = Get-HubLinkedPath $InstallDir $exe
  if (-not $exe -or $linked -ieq $exe) { return }
  $t = $ip.Trim()
  $tail = if ($t.StartsWith('"')) { $t.Substring($t.IndexOf('"', 1) + 1) } else { $t.Substring($exe.Length) }
  $new = "`"$linked`"$tail"
  Do-Step $ServiceName "service program path through the program links: $new" { Set-HubServiceImagePath $ServiceName $new }
}

function Save-ServiceSnapshot {
  # Service values an upgrade may change, restored as they were on rollback.
  if ($NoService -or -not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) { return $null }
  $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
  $p = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
  $w = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop
  $s = @{ ImagePath = "$($p.ImagePath)"; Account = "$($w.StartName)";
    Environment = $(if ($p.PSObject.Properties["Environment"]) { @($p.Environment) } else { $null }); PythonClass = ""; Nssm = @{} }
  $pc = Get-ItemProperty -Path "$k\PythonClass" -ErrorAction SilentlyContinue
  if ($pc) { $s.PythonClass = "$($pc.'(default)')" }
  $np = Get-ItemProperty -Path "$k\Parameters" -ErrorAction SilentlyContinue
  if ($np) { foreach ($n in @("Application", "AppDirectory", "AppParameters")) { if ($np.PSObject.Properties[$n]) { $s.Nssm[$n] = "$($np.$n)" } } }
  return $s
}

function Restore-ServiceSnapshot($s) {
  if (-not $s) { return }
  $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
  $ip = "$((Get-ItemProperty -Path $k -Name ImagePath -ErrorAction SilentlyContinue).ImagePath)"
  if ($s.ImagePath -and $ip -ne $s.ImagePath) { Do-Step $ServiceName "restore service program path $($s.ImagePath)" { Set-HubServiceImagePath $ServiceName $s.ImagePath } }
  $account = "$((Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue).StartName)"
  if ($s.Account -and $account -ine $s.Account) {
    Invoke-Native "sc.exe" (Get-HubScAccountArgs $ServiceName $s.Account) "restore service account $($s.Account)"
  }
  if ($null -ne $s.Environment) { Do-Step $k "restore service Environment" { New-ItemProperty -Path $k -Name "Environment" -PropertyType MultiString -Value $s.Environment -Force | Out-Null } }
  if ($s.PythonClass -and (Test-Path -LiteralPath "$k\PythonClass")) { Do-Step "$k\PythonClass" "restore PythonClass" { Set-ItemProperty -Path "$k\PythonClass" -Name "(default)" -Value $s.PythonClass } }
  foreach ($n in $s.Nssm.Keys) { Do-Step "$k\Parameters" "restore NSSM $n" { Set-ItemProperty -Path "$k\Parameters" -Name $n -Value $s.Nssm[$n] } }
}

function Remove-OldReleases([string]$keepCurrent, [string]$keepPrevious) {
  # After a healthy upgrade: the running release and the one before it stay; older ones go. Move an old release out
  # of releases\ before deleting it: Windows deletion can stop halfway on a locked file, and a half-deleted directory
  # must never remain visible as a rollback target. A failed move leaves the complete release untouched and selectable.
  $cleanup = Join-Path $InstallDir "release-cleanup"
  foreach ($q in @(Get-ChildItem -LiteralPath $cleanup -Directory -ErrorAction SilentlyContinue)) {
    try { Do-Step $q.FullName "finish removing quarantined release $($q.Name)" { Remove-HubFolder $q.FullName $q.FullName 2 } }
    catch { Write-Warning "Quarantined release $($q.FullName) is still locked and was not removed: $($_.Exception.Message)" }
  }
  foreach ($r in @(Get-HubReleases $InstallDir)) {
    if ($r.Dir -ieq "$keepCurrent".TrimEnd('\') -or $r.Dir -ieq "$keepPrevious".TrimEnd('\')) { continue }
    $quarantine = Join-Path $cleanup ("{0}-{1}" -f $r.Name, [Guid]::NewGuid().ToString("N"))
    try {
      Do-Step $r.Dir "quarantine old release $($r.Name) before removal" {
        if (-not (Test-Path -LiteralPath $cleanup)) { New-Item -ItemType Directory -Path $cleanup -Force | Out-Null }
        Move-Item -LiteralPath $r.Dir -Destination $quarantine -ErrorAction Stop
      }
    }
    catch {
      Write-Warning "Old release $($r.Dir) remains complete because it could not be quarantined: $($_.Exception.Message)"
      continue
    }
    try { Do-Step $quarantine "remove quarantined release $($r.Name)" { Remove-HubFolder $quarantine $quarantine 2 } }
    catch { Write-Warning "Old release $($r.Name) is quarantined and cannot be selected for rollback, but its files are still locked: $($_.Exception.Message)" }
  }
  if (-not $DryRun -and (Test-Path -LiteralPath $cleanup) -and -not (Get-ChildItem -LiteralPath $cleanup -Force -ErrorAction SilentlyContinue)) {
    Remove-Item -LiteralPath $cleanup -Force -ErrorAction SilentlyContinue
  }
}

function Write-LocalConfig {
  $cfg = $null
  if (Test-Path -LiteralPath $CfgPath) { $cfg = Get-Content -LiteralPath $CfgPath -Raw | ConvertFrom-Json }
  if (-not $cfg) { $cfg = New-Object psobject }
  if ($null -eq $cfg.PSObject.Properties["HelpDesk"]) { $cfg | Add-Member -NotePropertyName HelpDesk -NotePropertyValue (New-Object psobject) }
  foreach ($kv in @(@("DataDirectory", (Join-Path $DataDir "data")), @("LogDirectory", $LogDir))) {
    if ($null -ne $cfg.HelpDesk.PSObject.Properties[$kv[0]]) { $cfg.HelpDesk.($kv[0]) = $kv[1] } else { $cfg.HelpDesk | Add-Member -NotePropertyName $kv[0] -NotePropertyValue $kv[1] }
  }
  if ($Action -eq "Install" -and $DatabaseDir) {
    $o = $cfg
    foreach ($n in @("Reach", "Alarms")) {
      if ($null -eq $o.PSObject.Properties[$n]) { $o | Add-Member -NotePropertyName $n -NotePropertyValue (New-Object psobject) }
      $o = $o.$n
    }
    $o | Add-Member -NotePropertyName DatabasePath -NotePropertyValue (Join-Path $DatabaseDir "hub.db") -Force
  }
  elseif ($Action -eq "Install" -and $cfg.PSObject.Properties["Reach"] -and $cfg.Reach.PSObject.Properties["Alarms"] -and $cfg.Reach.Alarms.PSObject.Properties["DatabasePath"]) {
    $cfg.Reach.Alarms.DatabasePath = ""   # back to the default folder
  }
  $json = $cfg | ConvertTo-Json -Depth 12
  Do-Step $CfgPath "write machine config (no secrets)" { [IO.File]::WriteAllText($CfgPath, $json, (New-Object Text.UTF8Encoding($false))) }
}

function Preserve-HorizonTlsMode {
  # New releases verify Horizon certificates by default. Before an
  # upgrade changes that default, materialize the currently effective
  # file-backed value so an existing deployment keeps its prior behaviour.
  $cfg = $null
  if (Test-Path -LiteralPath $CfgPath) {
    try { $cfg = Get-Content -LiteralPath $CfgPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "Cannot preserve the Horizon TLS setting because $CfgPath is invalid JSON: $($_.Exception.Message)" }
  }
  if ($cfg -and $cfg.PSObject.Properties["Horizon"] -and
      $cfg.Horizon.PSObject.Properties["BypassCertificateValidation"]) {
    Write-Note "Horizon TLS verification: preserving the existing local setting."
    return
  }

  $toBool = {
    param([string]$value, [string]$source)
    $text = if ($null -eq $value) { "" } else { $value }
    switch ($text.Trim().ToLowerInvariant()) {
      { $_ -in @("1", "true", "yes", "on") } { return $true }
      { $_ -in @("0", "false", "no", "off") } { return $false }
      default { throw "$source has an invalid Boolean Horizon__BypassCertificateValidation value." }
    }
  }

  $prior = $null
  $serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
  $service = Get-ItemProperty -Path $serviceKey -Name Environment -ErrorAction SilentlyContinue
  if ($service -and $service.PSObject.Properties["Environment"]) {
    foreach ($line in @($service.Environment)) {
      $pair = "$line".Split([char]'=', 2)
      if ($pair.Count -eq 2 -and $pair[0] -ieq "Horizon__BypassCertificateValidation") {
        $prior = & $toBool $pair[1] "The $ServiceName service Environment"
        Write-Note "Horizon TLS verification: preserving the existing service Environment override."
        break
      }
    }
  }
  if ($null -eq $prior) {
    $machine = [Environment]::GetEnvironmentVariable("Horizon__BypassCertificateValidation", "Machine")
    if (-not [string]::IsNullOrWhiteSpace($machine)) {
      Write-Note "Horizon TLS verification: preserving the existing machine Environment override."
      return
    }
  }
  if ($null -eq $prior -and $NoService) {
    foreach ($scope in @("Process", "User")) {
      $ev = [Environment]::GetEnvironmentVariable("Horizon__BypassCertificateValidation", $scope)
      if (-not [string]::IsNullOrWhiteSpace($ev)) {
        $prior = & $toBool $ev "The $scope Environment"
        Write-Note "Horizon TLS verification: preserving the existing $scope Environment override."
        break
      }
    }
  }
  foreach ($name in @("appsettings.json", "appsettings.Production.json")) {
    if ($null -ne $prior) { break }
    $path = Join-Path $AppDir $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
    try {
      $old = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
      if ($old.PSObject.Properties["Horizon"] -and
          $old.Horizon.PSObject.Properties["BypassCertificateValidation"]) {
        $value = $old.Horizon.BypassCertificateValidation
        if ($value -isnot [bool]) { throw "$path has a non-Boolean Horizon.BypassCertificateValidation value." }
        $prior = [bool]$value
      }
    }
    catch { throw "Cannot read the existing Horizon TLS setting from ${path}: $($_.Exception.Message)" }
  }
  if ($null -eq $prior) {
    # Releases without this setting did not verify certificates.
    $prior = $true
    Write-Warning "The prior release has no readable Horizon TLS setting; preserving the legacy bypass=true behaviour for this upgrade."
  }

  if (-not $cfg) { $cfg = New-Object psobject }
  if (-not $cfg.PSObject.Properties["Horizon"]) {
    $cfg | Add-Member -NotePropertyName Horizon -NotePropertyValue (New-Object psobject)
  }
  $cfg.Horizon | Add-Member -NotePropertyName BypassCertificateValidation -NotePropertyValue $prior
  $tmp = "$CfgPath.tls-$([Guid]::NewGuid().ToString('N')).tmp"
  try {
    $json = $cfg | ConvertTo-Json -Depth 20
    [IO.File]::WriteAllText($tmp, $json, (New-Object Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $tmp -Destination $CfgPath -Force
  }
  finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
  }
  Write-Note "Horizon TLS verification: preserved BypassCertificateValidation=$prior in $CfgPath for this upgrade."
}

function Get-ServiceEnv([string]$hostKind = $Script:HostKind) {
  $v = @("HHD_SERVICE=1", "HHD_SERVICE_NAME=$ServiceName", "HHD_CONFIG=$CfgPath", "HHD_PORT=$Port", "HHD_HOST=$BindAddress",
         "HHD_WEB_ROOT=$(Join-Path $AppDir 'wwwroot')", "HelpDesk__DataDirectory=$(Join-Path $DataDir 'data')", "HelpDesk__LogDirectory=$LogDir",
         "PYTHONDONTWRITEBYTECODE=1", "PYTHONUTF8=1")
  if ($TlsCertPem) { $v += @("HHD_TLS_CERT=$TlsCertPem", "HHD_TLS_KEY=$TlsKeyPem") }
  if ($hostKind -eq "Pywin32") {
    # pythonservice.exe lives in the venv's site-packages\win32, so point it at the private runtime and the venv packages.
    $sp = Join-Path $Venv "Lib\site-packages"
    $v += @("PYTHONHOME=$PyHome", "PYTHONPATH=$AppDir;$sp;$(Join-Path $sp 'win32');$(Join-Path $sp 'win32\lib');$(Join-Path $sp 'Pythonwin')")
  }
  return $v
}

function Register-AppService($hst) {
  $account = Get-Account
  if ($hst.Kind -eq "Nssm") {
    $n = $hst.Nssm
    Invoke-Native $n @("install", $ServiceName, $VenvPython, "-m", "hhd", "serve") "nssm install"
    Add-Journal "service" $ServiceName
    foreach ($kv in @(@("AppDirectory", $AppDir), @("DisplayName", $DisplayName), @("Description", "Nova Hub: Omnissa Horizon health monitoring and help desk (read-only Horizon checks)."),
                      @("Start", "SERVICE_DELAYED_AUTO_START"), @("AppStdout", (Join-Path $LogDir "service-stdout.log")), @("AppStderr", (Join-Path $LogDir "service-stderr.log")),
                      @("AppRotateFiles", "1"), @("AppRotateBytes", "10485760"), @("AppExit", "Default Restart"), @("AppRestartDelay", "10000"), @("AppStopMethodConsole", "15000"))) {
      Invoke-Native $n @("set", $ServiceName, $kv[0], $kv[1]) "nssm set $($kv[0])"
    }
  }
  else {
    Do-Step $ServiceName "register pywin32 service host (python -m hhd.winservice install)" {
      $env:HHD_SERVICE_NAME = $ServiceName
      Push-Location $AppDir
      try { [void](Invoke-HubNative $VenvPython @("-m", "hhd.winservice", "--startup", "delayed", "install") "pywin32 service install"); Add-Journal "service" $ServiceName }
      finally { Pop-Location; Remove-Item Env:\HHD_SERVICE_NAME -ErrorAction SilentlyContinue }
    }
    Set-ServiceImageOnLinks
    Install-ServiceHostFiles
    Do-Step "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName\PythonClass" "set PythonPath to the app folder" {
      Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName\PythonClass" -Name "(default)" -Value "$AppDir\hhd\winservice.NovaHubService"
    }
  }
  Invoke-Native "sc.exe" (Get-HubScStartArgs $ServiceName $DisplayName) "sc.exe config start= delayed-auto"
  # Virtual accounts and gMSAs have no password, so no password= argument at all (PS 5.1 would drop an empty one
  # and sc.exe would then fail).
  Invoke-Native "sc.exe" (Get-HubScAccountArgs $ServiceName $account) "sc.exe config obj= $account"
  Set-ServiceSettings
}

function Get-ServiceHostExe {
  # The pythonservice.exe that SCM actually starts (pywin32 311 moves it to the venv root on install).
  $ip = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
  $exe = Get-HubServiceExePath $ip
  if (-not $exe) { $exe = Join-Path $Venv "pythonservice.exe" }
  return $exe
}

function Install-ServiceHostFiles {
  # Put python312.dll, python3.dll and the pywin32 DLLs next to the pythonservice.exe that SCM starts, then start that
  # host once the way SCM would (no PATH to the runtime) so a missing DLL fails setup here, with a clear message.
  $sp = Join-Path $Venv "Lib\site-packages"
  $exe = Get-ServiceHostExe
  $exeDir = Split-Path -Parent $exe
  if (-not (Test-Path -LiteralPath $exe)) {
    $orig = Join-Path $sp "win32\pythonservice.exe"
    Do-Step $exe "place pywin32 service host" { Copy-Item -LiteralPath $orig -Destination $exe -Force }
  }
  $src = Get-HubHostDllSources $PyHome $sp
  foreach ($n in $src.Keys) {
    Do-Step $exeDir "copy $n next to $(Split-Path -Leaf $exe)" { Copy-Item -LiteralPath $src[$n] -Destination $exeDir -Force }
  }
  if ($DryRun) { return }
  $missing = Get-HubMissingHostDlls $exeDir
  if ($missing.Count) { throw "The service host $exe is missing $($missing -join ', ') in $exeDir; the service could not start." }
  $sp2 = Join-Path $Venv "Lib\site-packages"
  $chk = Test-HubServiceHost $exe @{ PYTHONHOME = $PyHome; PYTHONPATH = "$AppDir;$sp2;$(Join-Path $sp2 'win32');$(Join-Path $sp2 'win32\lib')" }
  if (-not $chk.Ok) { throw "The service host $exe does not load (exit code $($chk.Code)$(if ($chk.Meaning) { ': ' + $chk.Meaning })). Output: $($chk.Output)" }
  Write-Note "Service host self-check: loads OK ($exe; python312.dll and pywin32 loaded)"
}

function Set-ServiceSettings {
  $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
  $vars = Get-ServiceEnv
  Do-Step $key "set Environment ($($vars.Count) values: $(($vars | ForEach-Object { $_.Split('=')[0] }) -join ', '))" {
    New-ItemProperty -Path $key -Name "Environment" -PropertyType MultiString -Value $vars -Force | Out-Null
  }
  # Restart after 10 s, 30 s, then 2 min; reset the failure count after a day; also on non-crash exits.
  Invoke-Native "sc.exe" (Get-HubScFailureArgs $ServiceName) "sc.exe failure (restart on failure)"
  Invoke-Native "sc.exe" (Get-HubScFailureFlagArgs $ServiceName) "sc.exe failureflag 1"
}

function Grant-Acl([string]$p, [string]$account, [string]$rights) {
  Do-Step $p "grant $account $rights" { [void](Invoke-HubNative "icacls.exe" (Get-HubIcaclsGrantArgs $p $account $rights) "icacls $p") }
}
function Protect-DatabaseDir {
  # Runs before anything opens a reused hub.db. -NoService runs as the current user, so that user keeps access.
  if (-not $DatabaseDir) { return }
  $full = @("S-1-5-18", "S-1-5-32-544")
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  if ($NoService) { $full += $me }
  $owner = if (Test-IsAdmin) { "S-1-5-32-544" } else { $me }
  Do-Step $DatabaseDir "replace owner and permissions (SYSTEM, Administrators$(if ($NoService) { ', current user' }) only)" { Protect-HubDatabaseDir $DatabaseDir $owner $full }
}
function Protect-DataDir([bool]$Everything = $false) {
  # A folder made on a data drive lets every local user in by default; it holds the database, settings and backups.
  # $Everything (a new install): also resets what is already inside, so nothing planted or left there stays open.
  if (-not $DryRun) {
    $why = Test-HubDataDirRemovable $DataDir
    if (-not $why -and (Test-HubJunction $DataDir)) { $why = "$DataDir is a link." }
    if ($why) { Write-Warning "Data folder permissions left as they are: $why"; return }
  }
  $full = @("S-1-5-18", "S-1-5-32-544")
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  if ($NoService) { $full += $me }
  $owner = if (Test-IsAdmin) { "S-1-5-32-544" } else { $me }
  Do-Step $DataDir "replace owner and permissions (SYSTEM, Administrators$(if ($NoService) { ', current user' }) only)" { if ($Everything) { Protect-HubDatabaseDir $DataDir $owner $full } else { Protect-HubFolder $DataDir $owner $full } }
}
function Grant-Folders {
  $a = Get-Account
  Protect-DataDir
  Grant-Acl $InstallDir $a "(OI)(CI)RX"
  Grant-Acl $DataDir $a "(OI)(CI)RX"
  Grant-Acl (Join-Path $DataDir "data") $a "(OI)(CI)M"
  if ($DatabaseDir) { Grant-Acl $DatabaseDir $a "(OI)(CI)M" }   # everyone else was removed by Protect-DatabaseDir
  Grant-Acl $LogDir $a "(OI)(CI)M"
  if ($TlsKeyPem) { Grant-Acl $TlsKeyPem $a "R" }
}

function Register-CertTask {
  # Settings > Certificate. The service account can't write <DataDir>\tls or restart itself, so the app drops a
  # request in <DataDir>\tls\requests (service: Modify) and starts this task (SYSTEM; only the service SID may run it),
  # which runs deploy\Set-NovaHubCertificate.ps1 -FromRequest.
  $a = Get-Account
  $req = Join-Path $DataDir "tls\requests"
  Ensure-Folder $req
  Do-Step $req "ACL: SYSTEM, Administrators Full; $a Modify (no inherited access)" {
    [void](Invoke-HubNative "icacls.exe" @($req, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "${a}:(OI)(CI)M", "/Q") "icacls $req")
  }
  $name = "$ServiceName Certificate"
  $script = Join-Path $InstallDir "deploy\Set-NovaHubCertificate.ps1"
  $arg = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`" -FromRequest -InstallDir `"$InstallDir`" -DataDir `"$DataDir`" -ServiceName $ServiceName"
  Do-Step $name "register scheduled task (SYSTEM, on demand; $a may start it)" {
    $existed = [bool](Get-ScheduledTask -TaskName $name -TaskPath "\" -ErrorAction SilentlyContinue)
    $act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $arg
    $pr = New-ScheduledTaskPrincipal -UserId "S-1-5-18" -LogonType ServiceAccount -RunLevel Highest
    $set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $name -TaskPath "\" -Action $act -Principal $pr -Settings $set -Description "Nova Hub: apply a certificate chosen in Settings > Certificate." -Force | Out-Null
    if (-not $existed) { Add-Journal "task" $name }
    $sid = (New-Object Security.Principal.NTAccount($a)).Translate([Security.Principal.SecurityIdentifier]).Value
    $ts = New-Object -ComObject Schedule.Service
    $ts.Connect()
    $t = $ts.GetFolder("\").GetTask($name)
    $t.SetSecurityDescriptor((Get-HubCertTaskSddl $t.GetSecurityDescriptor(4) $sid), 0)
  }
}

function Remove-CertTask {
  $name = "$ServiceName Certificate"
  if (Get-ScheduledTask -TaskName $name -TaskPath "\" -ErrorAction SilentlyContinue) { Do-Step $name "remove scheduled task" { Unregister-ScheduledTask -TaskName $name -TaskPath "\" -Confirm:$false } }
}

function Register-UpdateTask {
  # About > Updates. Same elevation pattern as Certificate: request under <DataDir>\updates\requests, SYSTEM task.
  $a = Get-Account
  $req = Join-Path $DataDir "updates\requests"
  Ensure-Folder $req
  Do-Step $req "ACL: SYSTEM, Administrators Full; $a Modify (no inherited access)" {
    [void](Invoke-HubNative "icacls.exe" @($req, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "${a}:(OI)(CI)M", "/Q") "icacls $req")
  }
  $name = "$ServiceName Update"
  $script = Join-Path $InstallDir "deploy\Apply-NovaHubUpdate.ps1"
  $arg = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`" -FromRequest -InstallDir `"$InstallDir`" -DataDir `"$DataDir`" -ServiceName $ServiceName"
  Do-Step $name "register scheduled task (SYSTEM, on demand; $a may start it)" {
    $existed = [bool](Get-ScheduledTask -TaskName $name -TaskPath "\" -ErrorAction SilentlyContinue)
    $act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $arg
    $pr = New-ScheduledTaskPrincipal -UserId "S-1-5-18" -LogonType ServiceAccount -RunLevel Highest
    $set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $name -TaskPath "\" -Action $act -Principal $pr -Settings $set -Description "Nova Hub: apply an installer chosen in About > Updates." -Force | Out-Null
    if (-not $existed) { Add-Journal "task" $name }
    $sid = (New-Object Security.Principal.NTAccount($a)).Translate([Security.Principal.SecurityIdentifier]).Value
    $ts = New-Object -ComObject Schedule.Service
    $ts.Connect()
    $t = $ts.GetFolder("\").GetTask($name)
    $t.SetSecurityDescriptor((Get-HubCertTaskSddl $t.GetSecurityDescriptor(4) $sid), 0)
  }
}

function Remove-UpdateTask {
  $name = "$ServiceName Update"
  if (Get-ScheduledTask -TaskName $name -TaskPath "\" -ErrorAction SilentlyContinue) { Do-Step $name "remove scheduled task" { Unregister-ScheduledTask -TaskName $name -TaskPath "\" -Confirm:$false } }
}

function Set-Firewall {
  if ($NoFirewall) { Write-Note "Firewall: skipped (-NoFirewall)"; return }
  $rule = "$ServiceName-In-TCP"
  if (Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue) { Do-Step $rule "remove old firewall rule" { Remove-NetFirewallRule -Name $rule } }
  Do-Step $rule "allow inbound TCP $Port from $($FirewallRemoteAddress -join ',')" {
    New-NetFirewallRule -Name $rule -DisplayName "$DisplayName (TCP $Port)" -Group "Nova Hub" -Direction Inbound -Action Allow `
      -Protocol TCP -LocalPort $Port -RemoteAddress $FirewallRemoteAddress -Profile Domain, Private | Out-Null
    Add-Journal "firewall" $rule
  }
}

function Stop-AppService {
  $s = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
  if ($s -and $s.Status -ne "Stopped") {
    Do-Step $ServiceName "stop service" {
      Stop-Service -Name $ServiceName -Force -NoWait
      try { $s.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(90)) } catch { throw "Service $ServiceName did not stop within 90 seconds." }
    }
  }
  Wait-ProgramFolderFree
}

function Wait-ProgramFolderFree {
  if ($DryRun -or -not (Test-Path -LiteralPath $InstallDir)) { return }
  $left = @(Wait-HubInstallProcesses $InstallDir 60 15)
  if ($left.Count) { throw "Still running from $InstallDir after the service stopped: $(($left | ForEach-Object { "$($_.Name) $($_.Id)" }) -join ', '). Nothing was replaced." }
}

function Test-Health {
  if ($DryRun) { Write-Note "Health probe: skipped (-WhatIf)"; return $true }
  $scheme = if ($TlsCertPem) { "https" } else { "http" }
  $url = "${scheme}://127.0.0.1:$Port/api/health"
  # 127.0.0.1 is never on the certificate and a self-signed certificate isn't trusted, so the probe accepts exactly
  # the certificate this run created or reused (thumbprint of the PEM the service serves), on this request only.
  $pin = ""
  if ($TlsCertPem) {
    $pin = Get-HubPemThumbprint $TlsCertPem
    if (-not $pin) { Write-Warning "Could not read the certificate thumbprint from $TlsCertPem." }
    Write-Note "Health probe   : $url (TLS 1.2, accepts only certificate $pin)"
  }
  $h = Test-HubHealth $url $pin $HealthTimeoutSeconds
  if ($h.Ok) { Write-Note "Health OK: $url (HTTP 200, attempt $($h.Attempts))"; return $true }
  Write-Warning "No healthy answer from $url within $HealthTimeoutSeconds s ($($h.Attempts) attempts). Last error: $($h.LastError). Check $LogDir and the Application event log."
  return $false
}

function Start-AppService {
  if ($NoStart) { Write-Note "Not starting (-NoStart)"; return $true }
  $since = Get-Date
  try { Do-Step $ServiceName "start service" { Start-Service -Name $ServiceName -ErrorAction Stop } }
  catch {
    Write-ServiceFailure $since
    throw "Service $ServiceName did not start: $(($Script:LastServiceFailure | Select-Object -First 3) -join ' | ')"
  }
  if (Test-Health) { return $true }
  Write-ServiceFailure $since
  return $false
}

function Write-ServiceFailure([datetime]$since) {
  # Event-log reason, exit codes and app log tail go into the setup log, so a failed start explains itself.
  Start-Sleep -Seconds 2
  $Script:LastServiceFailure = @(Get-HubServiceStartFailure $ServiceName $DisplayName $since $LogDir)
  Write-Host "    Why the service did not start:" -ForegroundColor Yellow
  foreach ($l in $Script:LastServiceFailure) { Write-Host "      $l" }
}

function Remove-AppService {
  $s = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
  if (-not $s) { Write-Note "Service $ServiceName is not installed."; return }
  Stop-AppService
  Invoke-Native "sc.exe" (Get-HubScDeleteArgs $ServiceName) "sc.exe delete"
}

function Add-TlsJournal([string]$dir) {
  # PEM files this run writes (they belong to the certificate, so they go with it on rollback; the folder stays).
  foreach ($f in @((Join-Path $dir "hub-cert.pem"), (Join-Path $dir "hub-key.pem"))) { if (-not (Test-Path -LiteralPath $f)) { Add-Journal "tlsfile" $f } }
}
function Resolve-Tls {
  # -TlsThumbprint / -SelfSignedTls -> PEM pair under <DataDir>\tls (the key file gets a private ACL).
  if (-not $TlsThumbprint -and -not $SelfSignedTls) { return }
  $dir = Join-Path $DataDir "tls"
  $Script:TlsCertPem = Join-Path $dir "hub-cert.pem"
  $Script:TlsKeyPem = Join-Path $dir "hub-key.pem"
  . (Join-Path $PSScriptRoot "NovaHub.Tls.ps1")
  if ($TlsThumbprint) {
    $c = Get-HubCertificate $TlsThumbprint
    Write-Note "Certificate    : $($c.Subject), expires $($c.NotAfter.ToString('yyyy-MM-dd')), $($c.Thumbprint)"
    Do-Step $dir "export certificate $($c.Thumbprint) to PEM (key file: SYSTEM, Administrators, service account)" { Add-TlsJournal $dir; [void](Export-HubTlsPem $c $dir) }
  }
  else {
    Do-Step "Cert:\LocalMachine\My" "create a self-signed certificate for $(if ($TlsDnsName) { $TlsDnsName -join ', ' } else { "$env:COMPUTERNAME (+FQDN, localhost)" })" {
      $c = New-HubSelfSignedCertificate $TlsDnsName
      Add-Journal "cert" "Cert:\LocalMachine\My\$($c.Thumbprint)"
      Add-TlsJournal $dir
      Write-Note "Certificate    : $($c.Subject), expires $($c.NotAfter.ToString('yyyy-MM-dd')), $($c.Thumbprint)"
      [void](Export-HubTlsPem $c $dir)
    }
  }
}

# ---- Hub database: the configured path, else <DataDir>\data\hub.db.
function Get-HubDbPath { return (Get-HubDatabasePath $DataDir) }

function Get-SetupPython {
  if (Test-Path -LiteralPath (Join-Path $PyHome "python.exe")) { return (Join-Path $PyHome "python.exe") }
  return (Join-Path $pkg.Python "python.exe")
}

function Backup-Database {
  $db = Get-HubDbPath
  if (-not (Test-Path -LiteralPath $db)) { Write-Note "No database at $db yet; nothing to back up."; return }
  $bk = Join-Path $DataDir "backups"
  Ensure-Folder $bk
  $dst = Join-Path $bk ("hub-{0}.db" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
  $py = Get-SetupPython
  Do-Step $dst "back up the database (SQLite online backup of $db)" {
    $br = Invoke-HubCapture $py @("-c", "import sqlite3,sys;s=sqlite3.connect(sys.argv[1]);d=sqlite3.connect(sys.argv[2]);s.backup(d);d.close();s.close()", $db, $dst)
    if ($br.Code -ne 0) { throw "database backup failed (exit code $($br.Code)): $(($br.Out | Select-Object -Last 3) -join ' | '); nothing was changed" }
    Write-Note "Database backup: $dst"
    $Script:DbBackup = $dst
  }
  Get-ChildItem -LiteralPath $bk -Filter "hub-*.db" -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -Skip 5 |
    ForEach-Object { $p = $_.FullName; Do-Step $p "remove old database backup" { Remove-Item -LiteralPath $p -Force } }
}

# ---- console instance, credential hand-off, service checks
function Stop-ConsoleInstances {
  $procs = Get-HubConsoleProcesses -Port $Port -ServiceName $ServiceName
  if (-not @($procs).Count) { Write-Note "No Nova Hub console instance on port $Port."; return }
  Do-Step "port $Port" "stop Nova Hub console instance(s): $((@($procs) | ForEach-Object { "$($_.Name) $($_.Id)" }) -join ', ')" {
    if (-not (Stop-HubConsoleProcesses $procs $Port)) { throw "Port $Port is still in use after stopping the console instance." }
  }
}

function Invoke-CredentialHandoff {
  # Credentials saved while the Hub ran in a console are bound to that Windows user; this run (same user, elevated)
  # seals them for this machine and the service re-protects them for its own account on first start.
  $db = Get-HubDbPath
  if (-not (Test-Path -LiteralPath $db)) { return }
  Do-Step $db "hand saved credentials over to the service account (sealed for this machine, applied on first start)" {
    $saved = @{}
    foreach ($kv in (Get-ServiceEnv)) { $n, $v = $kv.Split([char]'=', 2); if ($n -eq "HHD_SERVICE") { continue }; $saved[$n] = [Environment]::GetEnvironmentVariable($n); [Environment]::SetEnvironmentVariable($n, $v) }
    Push-Location $AppDir
    try {
      $hr = Invoke-HubCapture $VenvPython @("-m", "hhd", "handoff"); $o = $hr.Out
      if ($hr.Code -ne 0) { Write-Warning "Credential hand-off failed ($($hr.Code)): $(($o | Select-Object -Last 3) -join ' | '). Re-enter saved credentials in Settings if a poll fails." }
      else { Write-Note "Credential hand-off: $(($o | Select-Object -Last 1))" }
    }
    finally { Pop-Location; foreach ($n in $saved.Keys) { [Environment]::SetEnvironmentVariable($n, $saved[$n]) } }
  }
}

function Update-AppService($hst) {
  # Upgrades re-register the service: host, start type, account, environment and recovery.
  if ($hst.Kind -eq "Nssm") {
    Invoke-Native $hst.Nssm @("set", $ServiceName, "Application", $VenvPython) "nssm set Application"
    Invoke-Native $hst.Nssm @("set", $ServiceName, "AppParameters", "-m hhd serve") "nssm set AppParameters"
    Invoke-Native $hst.Nssm @("set", $ServiceName, "AppDirectory", $AppDir) "nssm set AppDirectory"
  }
  else {
    Do-Step $ServiceName "re-register pywin32 service host (python -m hhd.winservice update)" {
      $env:HHD_SERVICE_NAME = $ServiceName
      Push-Location $AppDir
      try { [void](Invoke-HubNative $VenvPython @("-m", "hhd.winservice", "--startup", "delayed", "update") "pywin32 service update") }
      finally { Pop-Location; Remove-Item Env:\HHD_SERVICE_NAME -ErrorAction SilentlyContinue }
    }
    Set-ServiceImageOnLinks
    Install-ServiceHostFiles
    Do-Step "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName\PythonClass" "set PythonPath to the app folder" {
      Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName\PythonClass" -Name "(default)" -Value "$AppDir\hhd\winservice.NovaHubService"
    }
  }
  Invoke-Native "sc.exe" (Get-HubScStartArgs $ServiceName $DisplayName) "sc.exe config start= delayed-auto"
  Invoke-Native "sc.exe" (Get-HubScAccountArgs $ServiceName (Get-Account)) "sc.exe config obj= $(Get-Account)"
  Set-ServiceSettings
}

function Confirm-Service([datetime]$since) {
  # Fails unless the service is registered as expected, Running, serving the port and logging Hosting: service=True.
  if ($DryRun -or $NoStart) { return $true }
  $expectedAccount = Get-Account
  $c = Test-HubServiceConfig $ServiceName $expectedAccount
  Write-Note "Service config : registered=$($c.Registered) start=$($c.StartType)$(if ($c.Delayed) { ' (Delayed)' }) recovery=$(if ($c.Recovery) { 'restart' } else { 'none' }) account=$($c.Account)"
  $h = Test-HubServiceHosting $ServiceName $Port $LogDir $since $HealthTimeoutSeconds
  Write-Note "Service state  : $(if ($h.Running) { 'Running' } else { 'not running' }); port $Port $(if ($h.OwnsPort) { 'served by the service' } else { 'NOT served by the service' })"
  if ($h.HostingLine) { Write-Note "Log            : $($h.HostingLine)" }
  $p = @($c.Problems) + @($h.Problems)
  if ($p.Count) { foreach ($x in $p) { Write-Host "    SERVICE CHECK FAILED: $x" -ForegroundColor Red }; return $false }
  Write-Host "    Service check OK: $ServiceName Running, Automatic (Delayed Start), restarts on failure, $expectedAccount, Hosting: service=True" -ForegroundColor Green
  return $true
}

function Invoke-UpgradeRollback([string]$reason, [int]$code) {
  # Every failed upgrade ends here: the reason (with file:line for an error), what was rolled back, and the exit code.
  Write-Step "Rollback"
  if ($DryRun) { Write-Host "UPGRADE FAILED (dry run, nothing changed; exit $code): $reason" -ForegroundColor Red; exit $code }
  Write-Host "UPGRADE FAILED: $reason. Rolling back$(if ($Script:Switched) { " to $($Script:PrevRelease)" })." -ForegroundColor Red
  try {
    # No file is copied back. The links go back to the previous release, which was never modified.
    if (-not $NoService) { try { Stop-AppService } catch { Write-Warning "$($_.Exception.Message)" } }
    $ho = Join-Path $DataDir "data\restore\handoff"
    if (Test-Path -LiteralPath $ho) { Do-Step $ho "remove the staged credential hand-off" { Remove-Item -LiteralPath $ho -Recurse -Force } }
    if ($Script:Switched) {
      if ($Script:PrevRelease -and (Read-HubReleaseInfo $Script:PrevRelease).Complete) {
        Do-Step $InstallDir "switch python, venv and app back to $($Script:PrevRelease)" { Switch-HubRelease $InstallDir $Script:PrevRelease }
        Write-Note "Program links point at $($Script:PrevRelease) again."
      }
      else { throw "no complete previous release to switch back to$(if ($Script:PrevRelease) { " ($($Script:PrevRelease) is missing python, venv or app)" })" }
      Restore-ServiceSnapshot $Script:SvcSnap
      Restore-UpgradeFiles
      if ($Script:StateBackup -and (Test-Path -LiteralPath $Script:StateBackup)) {
        Do-Step (Join-Path $InstallDir $StateName) "restore install settings of the previous version" { Copy-Item -LiteralPath $Script:StateBackup -Destination (Join-Path $InstallDir $StateName) -Force }
      }
      # A database layout the previous version may not read goes back to the backup taken before the upgrade.
      $db = Get-HubDbPath
      $now = Get-HubDbSchemaStamp $Script:ToolPython $db
      if ($Script:DbBackup -and $Script:SchemaBefore -and $now -and $now -ne $Script:SchemaBefore) {
        Do-Step $db "restore the database backup $($Script:DbBackup) (layout changed $($Script:SchemaBefore) -> $now)" {
          $kept = Restore-HubDatabase $Script:DbBackup $db (Join-Path $DataDir "backups")
          Write-Note "Database restored from $($Script:DbBackup); the database the new version wrote is kept as $kept"
        }
      }
      else { Write-Note "Database layout unchanged$(if ($now) { " ($now)" }); the database is kept as it is." }
      if ($Script:StagingDir -and (Test-Path -LiteralPath $Script:StagingDir) -and $Script:StagingDir -ine "$((Get-HubReleaseState $InstallDir).Current)") {
        try { Do-Step $Script:StagingDir "remove the failed release" { Remove-HubFolder $Script:StagingDir $Script:StagingDir 2 } } catch { Write-Warning "Failed release $($Script:StagingDir) not removed: $($_.Exception.Message)" }
      }
    }
    elseif ($Script:StagingDir -and (Test-Path -LiteralPath $Script:StagingDir) -and $Script:StagingDir -ine "$((Get-HubReleaseState $InstallDir).Current)") {
      try { Do-Step $Script:StagingDir "remove the staged release (never used)" { Remove-HubFolder $Script:StagingDir $Script:StagingDir 2 } } catch { Write-Warning "Staged release $($Script:StagingDir) not removed: $($_.Exception.Message)" }
    }
    if ($NoService) { }
    elseif ($added) { Write-Host "The new service is left stopped. Fix the reason above, then run Repair-NovaHubService.ps1 (elevated)." -ForegroundColor Yellow }
    elseif (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
      Write-Note "Starting the previous version of $ServiceName"
      $since = Get-Date
      if (-not (Start-AppService)) { throw "The rolled-back service did not answer the health check." }
      if (-not (Confirm-Service $since)) { throw "The rolled-back service did not pass the service checks." }
      Write-Note "Rolled-back version answers the health check."
    }
  }
  catch {
    Write-Host "ROLLBACK FAILED: $($_.Exception.Message) (at $(Split-Path -Leaf "$($_.InvocationInfo.ScriptName)"):$($_.InvocationInfo.ScriptLineNumber))" -ForegroundColor Red
    $code = 4
  }
  if ($code -eq 4) { Write-Host "UPGRADE FAILED AND ROLLBACK FAILED (exit 4): $reason" -ForegroundColor Red }
  else { Write-Host "UPGRADE ROLLED BACK (exit $code): $reason" -ForegroundColor Red }
  exit $code
}

function Write-InstallState($pkg) {
  $man = $null
  $mf = Join-Path $pkg.Dir "manifest.json"
  if (Test-Path -LiteralPath $mf) { try { $man = Get-Content -LiteralPath $mf -Raw | ConvertFrom-Json } catch { } }
  $st = [ordered]@{ product = "Nova Hub"; ServiceName = $ServiceName; InstallDir = $InstallDir; DataDir = $DataDir; LogDir = $LogDir
    Port = $Port; BindAddress = $BindAddress; TlsCertPem = $TlsCertPem; TlsKeyPem = $TlsKeyPem; NoService = [bool]$NoService
    Commit = $(if ($man) { "$($man.commit)" } else { "" }); Version = $(if ($man -and $man.PSObject.Properties["version"]) { "$($man.version)" } else { "" })
    Release = "$((Get-HubReleaseState $InstallDir).Current)"; UpdatedAt = (Get-Date).ToString("o") }
  $f = Join-Path $InstallDir $StateName
  Do-Step $f "write install settings (paths, port; no secrets)" { [IO.File]::WriteAllText($f, ($st | ConvertTo-Json), (New-Object Text.UTF8Encoding($false))) }
  $Script:InstallVersion = $st.Version; $Script:InstallCommit = $st.Commit
}

function Register-AppsEntry {
  # Apps & features entry. DisplayVersion is the plain version; the commit is a separate value and in
  # install.json. An upgrade calls this only after the service passed its checks, so a rolled-back upgrade never shows
  # the new version.
  if ($NoService) { return }
  $ver = if ($Script:InstallVersion) { $Script:InstallVersion } else { "2.0" }
  $un = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$(Join-Path $InstallDir 'deploy\Setup-NovaHub.ps1')`" -Uninstall -InstallDir `"$InstallDir`""
  $icon = Join-Path $InstallDir "app\wwwroot\hub.ico"
  Do-Step $ArpKey "register in Apps & features (uninstall entry, version $ver)" {
    if (-not (Test-Path -LiteralPath $ArpKey)) { New-Item -Path $ArpKey -Force | Out-Null; Add-Journal "registry" $ArpKey }
    $prev = Get-ItemProperty -LiteralPath $ArpKey -ErrorAction SilentlyContinue
    $date = if ($prev -and $prev.PSObject.Properties["InstallDate"] -and "$($prev.InstallDate)" -match '^\d{8}$') { "$($prev.InstallDate)" } else { (Get-Date).ToString("yyyyMMdd") }
    $kb = 0
    try { $kb = [int][math]::Ceiling(((Get-ChildItem -LiteralPath $InstallDir -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum) / 1KB) } catch { }
    $vals = @(@("DisplayName", $DisplayName), @("DisplayVersion", $ver), @("Publisher", "Endpoint Engineering"), @("InstallDate", $date),
              @("InstallLocation", $InstallDir), @("UninstallString", $un), @("QuietUninstallString", "$un -Silent"), @("Comments", "Data: $DataDir (kept on uninstall)"),
              @("Commit", "$($Script:InstallCommit)"))
    if (Test-Path -LiteralPath $icon) { $vals += , @("DisplayIcon", "$icon,0") }
    foreach ($kv in $vals) { New-ItemProperty -Path $ArpKey -Name $kv[0] -Value $kv[1] -PropertyType String -Force | Out-Null }
    $vp = "$ver".Split(".")
    $dw = @(@("NoModify", 1), @("NoRepair", 1), @("EstimatedSize", $kb))
    if ($vp.Count -ge 2 -and "$($vp[0])" -match '^\d+$' -and "$($vp[1])" -match '^\d+$') { $dw += , @("VersionMajor", [int]$vp[0]); $dw += , @("VersionMinor", [int]$vp[1]) }
    foreach ($kv in $dw) { New-ItemProperty -Path $ArpKey -Name $kv[0] -Value $kv[1] -PropertyType DWord -Force | Out-Null }
    Write-Note "Apps & features: $DisplayName $ver ($($Script:InstallCommit)), $([math]::Round($kb / 1024)) MB, icon $(if (Test-Path -LiteralPath $icon) { $icon } else { '(none)' })"
  }
  $url = "$(if ($TlsCertPem) { 'https' } else { 'http' })://localhost:$Port/"
  Do-Step $StartMenuLink "add Start menu shortcut '$DisplayName' ($url)" {
    if (-not (Test-Path -LiteralPath $StartMenuLink)) { Add-Journal "file" $StartMenuLink }
    [IO.File]::WriteAllText($StartMenuLink, "[InternetShortcut]`r`nURL=$url`r`n", (New-Object Text.ASCIIEncoding))
  }
}

function Copy-Scripts($pkg) {
  $src = Join-Path $pkg.Dir "deploy"
  if (-not (Test-Path -LiteralPath $src)) { $src = $PSScriptRoot }
  if ((Resolve-Path -LiteralPath $src).Path.TrimEnd('\') -ieq (Join-Path $InstallDir "deploy").TrimEnd('\')) { return }
  Mirror $src (Join-Path $InstallDir "deploy")
}

function Restore-UpgradeFiles {
  # Restore every shared file/directory that an upgrade can mutate outside the side-by-side release.
  if (-not $Script:UpgradeBackup -or -not (Test-Path -LiteralPath $Script:UpgradeBackup)) { return }
  $savedCfg = Join-Path $Script:UpgradeBackup (Split-Path -Leaf $CfgPath)
  if ($Script:ConfigExisted) {
    if (-not (Test-Path -LiteralPath $savedCfg -PathType Leaf)) { throw "configuration rollback copy is missing: $savedCfg" }
    Do-Step $CfgPath "restore pre-upgrade machine configuration" { Copy-Item -LiteralPath $savedCfg -Destination $CfgPath -Force }
  }
  elseif (Test-Path -LiteralPath $CfgPath) {
    Do-Step $CfgPath "remove configuration created by the failed upgrade" { Remove-Item -LiteralPath $CfgPath -Force }
  }

  $tlsCurrent = Join-Path $DataDir "tls"
  $tlsSaved = Join-Path $Script:UpgradeBackup "tls"
  if (Test-Path -LiteralPath $tlsCurrent) {
    Do-Step $tlsCurrent "quarantine failed-upgrade TLS files before safe removal" {
      # Rename first on the same volume into an administrator-only directory. Never recurse into or delete the moved
      # tree during rollback: a surviving service-token process could retain an open handle to tls\requests. Keeping
      # the quarantined tree for post-reboot administrator cleanup removes that check/use race entirely.
      $quarantineRoot = Join-Path $DataDir ".rollback-quarantine"
      New-Item -ItemType Directory -Path $quarantineRoot -Force | Out-Null
      [void](Invoke-HubNative "icacls.exe" @($quarantineRoot, "/inheritance:r", "/grant:r",
        "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/Q") "lock rollback quarantine")
      $quarantined = Join-Path $quarantineRoot ("tls-" + [guid]::NewGuid().ToString("N"))
      Move-Item -LiteralPath $tlsCurrent -Destination $quarantined -ErrorAction Stop
      if ($Script:TlsExisted) {
        New-Item -ItemType Directory -Path $tlsCurrent -Force | Out-Null
        [void](Invoke-HubNative "icacls.exe" @($tlsCurrent, "/inheritance:r", "/grant:r",
          "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/Q") "lock fresh TLS rollback directory")
      }
      Write-Note "Old TLS tree quarantined for post-reboot administrator cleanup: $quarantined"
    }
  }
  elseif ($Script:TlsExisted) {
    Do-Step $tlsCurrent "create fresh TLS rollback directory" {
      New-Item -ItemType Directory -Path $tlsCurrent -Force | Out-Null
      [void](Invoke-HubNative "icacls.exe" @($tlsCurrent, "/inheritance:r", "/grant:r",
        "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/Q") "lock fresh TLS rollback directory")
    }
  }
  if ($Script:TlsExisted) {
    if (-not (Test-Path -LiteralPath $tlsSaved -PathType Container)) { throw "TLS rollback copy is missing: $tlsSaved" }
    Do-Step $tlsCurrent "restore pre-upgrade TLS files and ACLs" {
      if (-not (Test-Path -LiteralPath $tlsCurrent -PathType Container)) {
        throw "fresh TLS rollback directory is missing: $tlsCurrent"
      }
      $argv = @($tlsSaved, $tlsCurrent, "/E", "/COPY:DATS", "/DCOPY:DAT", "/XJ", "/NFL", "/NDL", "/NJH", "/NJS", "/NP", "/R:2", "/W:2")
      [void](Invoke-HubNative "robocopy.exe" $argv "restore TLS files and ACLs" @(0, 1, 2, 3, 4, 5, 6, 7))
    }
  }

  foreach ($item in @(
    @{ Name = "privileged deploy scripts"; Current = (Join-Path $InstallDir "deploy"); Saved = (Join-Path $Script:UpgradeBackup "deploy"); Existed = $Script:DeployExisted }
  )) {
    if (Test-Path -LiteralPath $item.Current) {
      Do-Step $item.Current "remove failed-upgrade $($item.Name)" { Remove-Item -LiteralPath $item.Current -Recurse -Force }
    }
    if ($item.Existed) {
      if (-not (Test-Path -LiteralPath $item.Saved -PathType Container)) { throw "$($item.Name) rollback copy is missing: $($item.Saved)" }
      $parent = Split-Path -Parent $item.Current
      Do-Step $item.Current "restore pre-upgrade $($item.Name)" { Copy-Item -LiteralPath $item.Saved -Destination $parent -Recurse -Force }
    }
  }
}

# ------------------------------------------------------------------------------------------ main
Write-Step "$Action $ServiceName$(if ($DryRun) { ' (dry run: -WhatIf, nothing is changed)' })"
if (-not $DryRun -and -not $NoService -and -not (Test-IsAdmin)) { throw "Run from an elevated PowerShell (Run as administrator). Use -WhatIf for a dry run." }
$existing = if ($NoService) { $null } else { Get-Service -Name $ServiceName -ErrorAction SilentlyContinue }   # -NoService never touches a service
if ($Action -eq "Upgrade" -and $existing) {
  # Upgrades preserve the installed identity, including a gMSA. Changing identities also requires replacing every
  # program/data/TLS/task ACL atomically, so it is intentionally a separate repair/reinstall operation.
  $installedAccount = "$((Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop).StartName)"
  $installedAccount = Resolve-HubServiceAccount $ServiceName $installedAccount
  if ($PSBoundParameters.ContainsKey("ServiceAccount")) {
    $requestedAccount = Resolve-HubServiceAccount $ServiceName $ServiceAccount
    if ($requestedAccount -ine $installedAccount) {
      throw "Changing the service account during an upgrade is not supported because all data, TLS and task ACLs must change atomically. Omit -ServiceAccount to preserve $installedAccount."
    }
  }
  $ServiceAccount = $installedAccount
}
if (-not $NoService) { [void](Get-Account) }   # refuses accounts that would need a password, before anything changes
if ([int][bool]$TlsThumbprint + [int][bool]$SelfSignedTls + [int][bool]$PSBoundParameters.ContainsKey("TlsCertPem") -gt 1) { throw "Use only one of -TlsCertPem/-TlsKeyPem, -TlsThumbprint and -SelfSignedTls." }
if (($TlsCertPem -and -not $TlsKeyPem) -or ($TlsKeyPem -and -not $TlsCertPem)) { throw "HTTPS needs both -TlsCertPem and -TlsKeyPem." }
foreach ($f in @($TlsCertPem, $TlsKeyPem)) { if ($f -and -not (Test-Path -LiteralPath $f)) { throw "File not found: $f" } }
if ($Prior.ContainsKey("Source")) { Write-Note "Previous settings: $($Prior['Source'])" }

Write-Note "Install folder : $InstallDir  (python, venv, app)"
Write-Note "Config / data  : $CfgPath ; $(Join-Path $DataDir 'data')"
if ($Action -eq "Install") {
  $why = Test-HubDataDir $DataDir
  if ($why) { throw "-DataDir ${DataDir}: $why" }
  if (-not $DatabaseDir) { $DatabaseDir = Split-Path -Parent (Get-HubDbPath) }   # a kept data folder keeps its database path
  $why = Test-HubDatabaseDir $DatabaseDir $InstallDir $DataDir
  if ($why) { throw "-DatabaseDir ${DatabaseDir}: $why" }
  $DatabaseDir = [IO.Path]::GetFullPath($DatabaseDir.Trim()).TrimEnd('\')
  if ($DatabaseDir -ieq (Join-Path $DataDir "data")) { $DatabaseDir = "" }
}
$dbShown = if ($Action -eq "Install" -and $DatabaseDir) { Join-Path $DatabaseDir "hub.db" } else { Get-HubDbPath }
Write-Note "Database       : $dbShown"
Write-Note "Logs           : $LogDir"
Write-Note "Account        : $(Get-Account)"
Write-Note "Listen         : $(if ($TlsCertPem -or $TlsThumbprint -or $SelfSignedTls) { 'https' } else { 'http' })://${BindAddress}:$Port"
if ($NoService) { Write-Note "Mode           : -NoService (files, venv and config only; no service, ACLs, firewall or registry)" }

switch ($Action) {
  "Install" {
    if ($existing -and -not $DryRun) { throw "Service $ServiceName already exists. Use -Upgrade, or -Uninstall first (Setup-NovaHub.ps1 repairs a partial install)." }
    if ($existing) { Write-Warning "Service $ServiceName exists (dry run continues as if it had been removed)." }
    $ok = $false
    try {
    if ($NoService -and (Test-Path -LiteralPath (Join-Path $InstallDir $StateName))) { throw "$InstallDir already has an install. Use -Upgrade, or -Uninstall first." }
    $pkg = Resolve-Package
    $hst = Resolve-Host $pkg.Dir
    $Script:HostKind = $hst.Kind
    Write-Note "Package        : $($pkg.Dir) ($($pkg.Wheels) wheels), Python $($pkg.Python)"
    Write-Note "Service host   : $($hst.Kind)$(if ($hst.Nssm) { " ($($hst.Nssm))" })"
    Write-Step "Folders and files"
    foreach ($d in @($InstallDir, $DataDir, (Join-Path $DataDir "data"), (Join-Path $DataDir "backups"), $LogDir, $DatabaseDir)) { if ($d) { Ensure-Folder $d } }
    Protect-DataDir $true
    Protect-DatabaseDir
    $rs0 = Get-HubReleaseState $InstallDir
    if ($rs0.Layout -ne "None" -and -not $DryRun) { throw "$InstallDir already has program files ($($rs0.Layout)). Use -Upgrade, or -Uninstall first." }
    Copy-Scripts $pkg
    Write-LocalConfig
    $rel = New-HubRelease $pkg $hst
    Do-Step $InstallDir "link python, venv and app to $rel" { Switch-HubRelease $InstallDir $rel; foreach ($n in $Script:HubReleaseParts) { Add-Journal "link" (Join-Path $InstallDir $n) } }
    Invoke-HubConfigCheck
    Write-Step "TLS"
    Resolve-Tls
    if (-not $TlsCertPem) { Write-Note "HTTP only (no certificate given)" }
    Write-InstallState $pkg
    Register-AppsEntry
    if ($NoService) {
      if ($DryRun) { Write-Host "Dry run finished: $($Script:Plan.Count) steps planned, nothing changed." -ForegroundColor Yellow }
      else { Write-Host "Files installed (no service). Run: $(Join-Path $InstallDir 'deploy\Start-NovaHub.ps1') -Python `"$VenvPython`" -AppDir `"$AppDir`" -ConfigPath `"$CfgPath`" -DataDir `"$(Join-Path $DataDir 'data')`" -LogDir `"$LogDir`" -Port $Port" -ForegroundColor Green }
      break
    }
    Write-Step "Service"
    Stop-ConsoleInstances
    Register-AppService $hst
    Invoke-CredentialHandoff
    Write-Step "Permissions"
    Grant-Folders
    Register-CertTask
    Register-UpdateTask
    Write-Step "Firewall"
    Set-Firewall
    Write-Step "Start"
    $since = Get-Date
    if (-not (Start-AppService)) { throw "The service started but did not answer the health check." }
    if (-not (Confirm-Service $since)) { throw "The service is not running as expected (see SERVICE CHECK FAILED above)." }
    $ok = $true
    }
    catch {
      Write-Host "INSTALL FAILED: $($_.Exception.Message)" -ForegroundColor Red
      Write-Host "    at $($_.InvocationInfo.ScriptName):$($_.InvocationInfo.ScriptLineNumber)"
      if (-not $DryRun) {
        Write-Step "Rollback"
        $bad = Invoke-HubRollback @(@($DataDir, $DatabaseDir) | Where-Object { $_ })
        if ($bad) { Write-Host "Rollback left $bad item(s); see above." -ForegroundColor Red } else { Write-Host "Rolled back. Kept the data folder $DataDir." -ForegroundColor Yellow }
      }
      exit 3
    }
    if (-not $ok) { break }
    if ($DryRun) { Write-Host "Dry run finished: $($Script:Plan.Count) steps planned, nothing changed." -ForegroundColor Yellow }
    else { Write-Host "Installed $ServiceName." -ForegroundColor Green }
  }
  "Upgrade" {
    if (-not $existing -and -not $DryRun -and -not $NoService -and -not $AddService) { throw "Service $ServiceName is not installed. Run without -Upgrade to install." }
    if (-not $existing -and -not $NoService) { Write-Note "Service $ServiceName is not installed yet; this upgrade registers it." }
    $pkg = Resolve-Package
    $installedHost = if ($existing) { Get-InstalledServiceHost } else { $null }
    $hst = if ($installedHost) { Resolve-Host $pkg.Dir $installedHost.Kind $installedHost.Nssm } else { Resolve-Host $pkg.Dir }
    $Script:HostKind = $hst.Kind
    Write-Note "Service host   : $($hst.Kind)$(if ($installedHost) { ' (preserved from the installed service)' } elseif ($hst.Nssm) { " ($($hst.Nssm))" })"
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $added = -not $existing
    $Script:Switched = $false; $Script:PrevRelease = ""; $Script:StagingDir = ""; $Script:DbBackup = ""; $Script:SchemaBefore = ""
    $Script:SvcSnap = $null; $Script:StateBackup = ""; $Script:UpgradeBackup = ""
    $Script:ConfigExisted = $false; $Script:TlsExisted = $false; $Script:DeployExisted = $false
    $Script:ToolPython = Join-Path $pkg.Python "python.exe"
    $healthy = $false; $reason = ""; $failCode = 2

    # Read-only checks; a problem stops here with nothing changed.
    Write-Step "Preflight (nothing is changed yet)"
    $pf = Test-HubUpgradePreflight $InstallDir $DataDir $pkg.Dir (-not $NoService -and -not $added) ([bool]$existing)
    foreach ($n in $pf.Notes) { Write-Note $n }
    if (-not $pf.Ok) {
      foreach ($p in $pf.Problems) { Write-Host "    PREFLIGHT FAILED: $p" -ForegroundColor Red }
      Write-Host "UPGRADE STOPPED (exit 5): preflight failed. Nothing was changed; $ServiceName was not stopped." -ForegroundColor Red
      exit 5
    }
    Write-Note "Preflight OK"

    # The new version is built next to the running one; a failure here leaves the running version untouched.
    Write-Step "Stage the new version (the running version keeps running)"
    try { $newRel = New-HubRelease $pkg $hst }
    catch {
      $why = "$($_.Exception.Message) (at $(Split-Path -Leaf "$($_.InvocationInfo.ScriptName)"):$($_.InvocationInfo.ScriptLineNumber))"
      Write-Host "STAGING FAILED: $why" -ForegroundColor Red
      if (-not $DryRun -and $Script:StagingDir -and (Test-Path -LiteralPath $Script:StagingDir)) {
        try { Remove-HubFolder $Script:StagingDir $Script:StagingDir 2 } catch { Write-Warning "Staged folder $($Script:StagingDir) not removed: $($_.Exception.Message)" }
      }
      Write-Host "UPGRADE STOPPED (exit 5): the new version could not be staged. Nothing was changed; $ServiceName was not stopped." -ForegroundColor Red
      exit 5
    }

    try {
    Write-Step "Stop and back up"
    if (-not $NoService) { Stop-AppService; Stop-ConsoleInstances }
    Backup-Database
    $Script:SchemaBefore = Get-HubDbSchemaStamp $Script:ToolPython (Get-HubDbPath)
    if ($Script:SchemaBefore) { Write-Note "Database layout: $($Script:SchemaBefore)" }
    $cfgBackup = Join-Path $DataDir ("backups\upgrade-$stamp")
    Do-Step $cfgBackup "back up settings, certificates and install settings (appsettings.Local.json, tls\, $StateName)" {
      New-Item -ItemType Directory -Path $cfgBackup -Force | Out-Null
      $Script:UpgradeBackup = $cfgBackup
      $Script:ConfigExisted = Test-Path -LiteralPath $CfgPath -PathType Leaf
      if ($Script:ConfigExisted) { Copy-Item -LiteralPath $CfgPath -Destination $cfgBackup -Force }
      $tlsDir = Join-Path $DataDir "tls"
      $Script:TlsExisted = Test-Path -LiteralPath $tlsDir -PathType Container
      if ($Script:TlsExisted) {
        $tlsBackup = Join-Path $cfgBackup "tls"
        New-Item -ItemType Directory -Path $tlsBackup -Force | Out-Null
        $argv = @($tlsDir, $tlsBackup, "/E", "/COPY:DATS", "/DCOPY:DAT", "/XJ", "/NFL", "/NDL", "/NJH", "/NJS", "/NP", "/R:2", "/W:2")
        [void](Invoke-HubNative "robocopy.exe" $argv "back up TLS files and ACLs" @(0, 1, 2, 3, 4, 5, 6, 7))
      }
      $deployDir = Join-Path $InstallDir "deploy"
      $Script:DeployExisted = Test-Path -LiteralPath $deployDir -PathType Container
      if ($Script:DeployExisted) { Copy-Item -LiteralPath $deployDir -Destination $cfgBackup -Recurse -Force }
      $sf = Join-Path $InstallDir $StateName
      if (Test-Path -LiteralPath $sf) { Copy-Item -LiteralPath $sf -Destination $cfgBackup -Force; $Script:StateBackup = Join-Path $cfgBackup $StateName }
      Write-Note "Settings backup: $cfgBackup"
    }
    Preserve-HorizonTlsMode
    $Script:SvcSnap = Save-ServiceSnapshot

    Write-Step "Switch to the new version (links only; the previous version's files are not touched)"
    $rs = Get-HubReleaseState $InstallDir
    if ($rs.Layout -eq "Legacy") {
      $old = "$($Prior['Version'])"; if (-not $old) { $old = "previous" }
      $Script:PrevRelease = Join-Path $ReleasesDir ("{0}-{1}" -f (Get-Date).AddSeconds(-1).ToString("yyyyMMdd-HHmmss"), $old)
      Do-Step $Script:PrevRelease "move python, venv and app of version $old into a release folder (rename, nothing copied)" {
        $mv = Move-HubLegacyToRelease $InstallDir $Script:PrevRelease
        Write-HubReleaseInfo $Script:PrevRelease @{ Version = "$($Prior['Version'])"; Commit = "$($Prior['Commit'])"; CreatedAt = (Get-Date).ToString("o") }
        Write-Note "Previous version now in $($Script:PrevRelease) ($($mv -join ', '))"
      }
    }
    elseif ($rs.Current) { $Script:PrevRelease = $rs.Current }
    if ($Script:PrevRelease) { Write-Note "Previous version: $($Script:PrevRelease)" } else { Write-Note "No previous version to keep." }
    Do-Step $newRel "record the pre-upgrade database backup on the new release" { Write-HubReleaseInfo $newRel @{ DbBackup = "$($Script:DbBackup)"; SchemaStamp = "$($Script:SchemaBefore)" } }
    Do-Step $InstallDir "link python, venv and app to $newRel" { Switch-HubRelease $InstallDir $newRel; $Script:Switched = $true }
    Copy-Scripts $pkg
    if ($DrillFailAfterSwitch) { throw "drill: failure injected right after the switch (-DrillFailAfterSwitch)" }
    Invoke-HubConfigCheck
    if (-not $NoService -and $hst.Kind -eq "Pywin32") { Install-ServiceHostFiles }
    Write-Step "TLS and install settings"
    Resolve-Tls
    Write-InstallState $pkg
    # No scheduled purges any more; the old defaults (History 30 / Alarms 90 days) become 0 = keep forever.
    Write-Step "Retention"
    if (Test-Path -LiteralPath $CfgPath) {
      Do-Step $CfgPath "retention: keep data forever (old 30/90-day defaults -> 0)" {
        Push-Location $AppDir
        try {
          $rr = Invoke-HubCapture $VenvPython @("-m", "hhd.retention", "migrate-config", $CfgPath)
          if ($rr.Code -ne 0) { Write-Warning "Retention settings not migrated (exit code $($rr.Code)): $(($rr.Out | Select-Object -Last 3) -join ' | '). Nothing is purged automatically; check Settings > Backup & restore > Data retention." }
          else { Write-Note "$(($rr.Out | Select-Object -Last 1))" }
        }
        finally { Pop-Location }
      }
    }
    else { Write-Note "Retention: no $CfgPath; defaults keep data forever." }
    if ($NoService) {
      if ($DryRun) { Write-Host "Dry run finished: $($Script:Plan.Count) steps planned, nothing changed." -ForegroundColor Yellow } else { Write-Host "Upgraded the files in $InstallDir (no service)." -ForegroundColor Green }
      $healthy = $true
    }
    else {
    Write-Step "Service"
    if ($added) { Register-AppService $hst } else { Update-AppService $hst }
    Invoke-CredentialHandoff
    Write-Step "Permissions"
    Grant-Folders
    try { Register-CertTask } catch { Write-Warning "Settings > Certificate is unavailable until the task is registered: $($_.Exception.Message)" }
    try { Register-UpdateTask } catch { Write-Warning "About > Updates is unavailable until the task is registered: $($_.Exception.Message)" }
    if ($PSBoundParameters.ContainsKey("Port") -or $added) { Write-Step "Firewall"; if (-not $NoFirewall) { Set-Firewall } }
    Write-Step "Start"
    $since = Get-Date
    $healthy = Start-AppService
    if (-not $healthy) { $reason = "the service did not answer the health check" }
    else { $healthy = Confirm-Service $since; if (-not $healthy) { $reason = "the service did not pass the checks above (SERVICE CHECK FAILED)" } }
    }
    }
    catch {
      $healthy = $false; $failCode = 3
      $reason = "$($_.Exception.Message) (at $(Split-Path -Leaf "$($_.InvocationInfo.ScriptName)"):$($_.InvocationInfo.ScriptLineNumber))"
      Write-Host "UPGRADE ERROR: $reason" -ForegroundColor Red
    }
    if (-not $healthy) { Invoke-UpgradeRollback $reason $failCode }
    if (-not $NoService) { try { Register-AppsEntry } catch { Write-Warning "Apps & features entry not updated: $($_.Exception.Message) (at $(Split-Path -Leaf "$($_.InvocationInfo.ScriptName)"):$($_.InvocationInfo.ScriptLineNumber))" } }
    # After a healthy upgrade: this release + the previous one stay (Setup.cmd -Rollback); older releases, legacy
    # <InstallDir>.bak-* copies and old logs go. Clean-up never fails the upgrade.
    Clear-HubOldLogs $LogDir 5
    Remove-OldReleases $newRel $Script:PrevRelease
    Get-ChildItem -Path (Split-Path -Parent $InstallDir) -Directory -Filter "$(Split-Path -Leaf $InstallDir).bak-*" -ErrorAction SilentlyContinue |
      ForEach-Object { $p = $_.FullName; try { Do-Step $p "remove old program copy" { Remove-HubFolder $p $p 2 } } catch { Write-Warning "Old copy $p not removed: $($_.Exception.Message)" } }
    Write-Note "Rollback available: $(Join-Path $InstallDir 'deploy\Setup-NovaHub.ps1') -Rollback  (to $($Script:PrevRelease))"
    if ($DryRun) { Write-Host "Dry run finished: $($Script:Plan.Count) steps planned, nothing changed." -ForegroundColor Yellow } else { Write-Host "Upgraded $ServiceName." -ForegroundColor Green }
    Write-Step "Done (exit 0)"
  }
  "Rollback" {
    # Back to the previous release (or -To <release folder name>). Links only; the release being left is kept, so
    # running -Upgrade again or -Rollback -To <it> returns to it. A target that fails its checks is switched back.
    $rs = Get-HubReleaseState $InstallDir
    if ($rs.Layout -ne "Release") { throw "$InstallDir has no side-by-side release folders ($($rs.Layout)); upgrade once before using -Rollback." }
    $cur = Read-HubReleaseInfo $rs.Current
    $all = @(Get-HubReleases $InstallDir)
    Write-Step "Releases (* = running)"
    foreach ($r in $all) { Write-Note ("{0} {1,-10} {2}{3}" -f $(if ($r.Dir -ieq $cur.Dir) { "*" } else { " " }), $r.Version, $r.Name, $(if (-not $r.Complete) { "  (incomplete, not usable)" } else { "" })) }
    $others = @($all | Where-Object { $_.Dir -ine $cur.Dir -and $_.Complete })
    $rbTo = if ($To) { $all | Where-Object { $_.Name -ieq $To -or $_.Dir -ieq $To.TrimEnd('\') } | Select-Object -First 1 }
              else { @($others | Where-Object { $_.Name -lt $cur.Name }) + $others | Select-Object -First 1 }
    if (-not $rbTo) { throw "$(if ($To) { "No release $To in $ReleasesDir." } else { "No other complete release in $ReleasesDir to switch to." }) Nothing was changed." }
    if (-not $rbTo.Complete) { throw "Release $($rbTo.Name) is missing python, venv or app. Nothing was changed." }
    if ($rbTo.Dir -ieq $cur.Dir) { throw "$($rbTo.Name) is already running. Nothing was changed." }
    Write-Note "Switch: $($cur.Name) ($($cur.Version)) -> $($rbTo.Name) ($($rbTo.Version))"
    $Script:ToolPython = Join-Path $rbTo.Dir "python\python.exe"
    $db = Get-HubDbPath
    $stampNow = Get-HubDbSchemaStamp $Script:ToolPython $db
    if ($RestoreDatabase -and -not ($cur.DbBackup -and (Test-Path -LiteralPath $cur.DbBackup))) { throw "-RestoreDatabase: no database backup recorded for $($cur.Name). Nothing was changed." }
    if (-not $RestoreDatabase -and $cur.SchemaStamp -and $stampNow -and $stampNow -ne $cur.SchemaStamp) {
      Write-Warning "$($cur.Version) changed the database layout ($($cur.SchemaStamp) -> $stampNow). If $($rbTo.Version) does not start, run again with -RestoreDatabase (puts back $($cur.DbBackup); the current database is kept aside, not deleted)."
    }
    $Script:RbSwitched = $false; $ok = $false; $why = ""
    try {
      Write-Step "Stop and back up"
      if (-not $NoService) { Stop-AppService }
      Backup-Database
      Write-Step "Switch"
      Do-Step $InstallDir "link python, venv and app to $($rbTo.Dir)" { Switch-HubRelease $InstallDir $rbTo.Dir; $Script:RbSwitched = $true }
      if ($RestoreDatabase) {
        Do-Step $db "restore the database backup $($cur.DbBackup)" { $kept = Restore-HubDatabase $cur.DbBackup $db (Join-Path $DataDir "backups"); Write-Note "Database restored; the database it replaced is kept as $kept" }
      }
      $sf = Join-Path $InstallDir $StateName
      Do-Step $sf "install settings: version $($rbTo.Version)" {
        $j = Get-Content -LiteralPath $sf -Raw | ConvertFrom-Json
        foreach ($kv in @(@("Version", "$($rbTo.Version)"), @("Commit", "$($rbTo.Commit)"), @("Release", $rbTo.Dir), @("UpdatedAt", (Get-Date).ToString("o")))) {
          if ($j.PSObject.Properties[$kv[0]]) { $j.($kv[0]) = $kv[1] } else { $j | Add-Member -NotePropertyName $kv[0] -NotePropertyValue $kv[1] }
        }
        [IO.File]::WriteAllText($sf, ($j | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
      }
      if ($NoService) { $ok = $true }
      else {
        Set-ServiceImageOnLinks
        Write-Step "Start"
        $since = Get-Date
        $ok = Start-AppService
        if ($ok) { $ok = Confirm-Service $since; if (-not $ok) { $why = "the service did not pass the checks above" } } else { $why = "the service did not answer the health check" }
      }
    }
    catch { $ok = $false; $why = "$($_.Exception.Message) (at $(Split-Path -Leaf "$($_.InvocationInfo.ScriptName)"):$($_.InvocationInfo.ScriptLineNumber))"; Write-Host "ROLLBACK ERROR: $why" -ForegroundColor Red }
    if (-not $ok) {
      if ($DryRun) { Write-Host "Dry run: rollback would stop here: $why" -ForegroundColor Red; exit 2 }
      Write-Step "Back to $($cur.Name)"
      try {
        if ($Script:RbSwitched) {
          if (-not $NoService) { try { Stop-AppService } catch { Write-Warning "$($_.Exception.Message)" } }
          Do-Step $InstallDir "link python, venv and app back to $($cur.Dir)" { Switch-HubRelease $InstallDir $cur.Dir }
          $sb = Join-Path $DataDir "backups"
          if ($RestoreDatabase -and $Script:DbBackup) { Do-Step $db "put back the database from before this rollback" { [void](Restore-HubDatabase $Script:DbBackup $db $sb) } }
          $sf = Join-Path $InstallDir $StateName
          Do-Step $sf "install settings: version $($cur.Version)" {
            $j = Get-Content -LiteralPath $sf -Raw | ConvertFrom-Json
            foreach ($kv in @(@("Version", "$($cur.Version)"), @("Commit", "$($cur.Commit)"), @("Release", $cur.Dir))) { if ($j.PSObject.Properties[$kv[0]]) { $j.($kv[0]) = $kv[1] } }
            [IO.File]::WriteAllText($sf, ($j | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
          }
        }
        if (-not $NoService -and (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
          $since = Get-Date
          if (-not (Start-AppService)) { throw "$($cur.Version) did not answer the health check after switching back." }
          if (-not (Confirm-Service $since)) { throw "$($cur.Version) did not pass the service checks after switching back." }
          Write-Note "$($cur.Version) answers the health check."
        }
      }
      catch { Write-Host "SWITCH BACK FAILED: $($_.Exception.Message)" -ForegroundColor Red; exit 4 }
      Write-Host "ROLLBACK NOT DONE (exit 2): $why. Still on $($cur.Name) ($($cur.Version))." -ForegroundColor Red
      exit 2
    }
    $Script:InstallVersion = "$($rbTo.Version)"; $Script:InstallCommit = "$($rbTo.Commit)"
    if (-not $NoService) { try { Register-AppsEntry } catch { Write-Warning "Apps & features entry not updated: $($_.Exception.Message)" } }
    if ($DryRun) { Write-Host "Dry run finished: $($Script:Plan.Count) steps planned, nothing changed." -ForegroundColor Yellow }
    else { Write-Host "Rolled back to $($rbTo.Name) ($($rbTo.Version)). $($cur.Name) is kept: -Rollback -To $($cur.Name) returns to it." -ForegroundColor Green }
  }
  "Uninstall" {
    $ownCert = ""
    if ($RemoveData) {
      $why = Test-HubDataDirRemovable $DataDir
      if ($why) { throw "The data folder can't be deleted: $why Nothing was changed." }
      # Only the certificate setup created for this install: same thumbprint as the one served, and setup's own name.
      $tp = Get-HubPemThumbprint (Join-Path $DataDir "tls\hub-cert.pem")
      if ($tp) { $ownCert = "$(Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $tp -and $_.FriendlyName -eq 'Nova Hub (self-signed)' } | Select-Object -First 1 -ExpandProperty PSPath)" }
    }
    if (-not $NoService) {
      Write-Step "Stop and remove the service"
      Remove-AppService
      Remove-CertTask
      Remove-UpdateTask
      if (Get-NetFirewallRule -Name "$ServiceName-In-TCP" -ErrorAction SilentlyContinue) { Do-Step "$ServiceName-In-TCP" "remove firewall rule" { Remove-NetFirewallRule -Name "$ServiceName-In-TCP" } }
      if (Test-Path -LiteralPath $ArpKey) { Do-Step $ArpKey "remove the Apps & features entry" { Remove-Item -LiteralPath $ArpKey -Recurse -Force } }
      if (Test-Path -LiteralPath $StartMenuLink) { Do-Step $StartMenuLink "remove Start menu shortcut" { Remove-Item -LiteralPath $StartMenuLink -Force } }
    }
    Write-Step "Remove program files"
    if ((Get-Location).Path -like "$InstallDir*") { Set-Location -LiteralPath $env:SystemRoot }
    if (Test-Path -LiteralPath $InstallDir) { Do-Step $InstallDir "remove python, venv, app and scripts" { [void](Wait-HubInstallProcesses $InstallDir 30 15); Remove-HubFolder $InstallDir $InstallDir } }
    $dbFile = Get-HubDbPath
    if ($RemoveData) { Write-Step "Remove data" }
    if ($RemoveData -and -not $dbFile.StartsWith("$($DataDir.TrimEnd('\'))\", [StringComparison]::OrdinalIgnoreCase)) {
      # A database outside the data folder: only the Hub's own files, then the folder if nothing else is in it.
      $dbHome = Split-Path -Parent $dbFile
      foreach ($n in @((Split-Path -Leaf $dbFile), "user_activity.db")) {
        foreach ($x in @("", "-wal", "-shm")) { $f = Join-Path $dbHome "$n$x"; if (Test-Path -LiteralPath $f) { Do-Step $f "remove database file" { Remove-Item -LiteralPath $f -Force } } }
      }
      $bk = Join-Path $dbHome "backups"
      if (Test-Path -LiteralPath $bk) {
        foreach ($f in @(Get-ChildItem -LiteralPath $bk -File -Force | Where-Object { $_.Name -like "hub-before-*.db" -or $_.Name -like "appsettings.Local-before-restore-*.json" })) { Do-Step $f.FullName "remove database copy" { Remove-Item -LiteralPath $f.FullName -Force } }
        if (-not @(Get-ChildItem -LiteralPath $bk -Force).Count) { Do-Step $bk "remove empty backup folder" { Remove-Item -LiteralPath $bk -Force } }
      }
      if ((Test-Path -LiteralPath $dbHome) -and -not @(Get-ChildItem -LiteralPath $dbHome -Force).Count) { Do-Step $dbHome "remove empty database folder" { Remove-Item -LiteralPath $dbHome -Force } }
    }
    if ($RemoveData) { if (Test-Path -LiteralPath $DataDir) { Do-Step $DataDir "remove config, data and logs" { Remove-HubFolder $DataDir $InstallDir } }
      if ($ownCert) { Do-Step $ownCert "remove the self-signed certificate" { Remove-Item -LiteralPath $ownCert -DeleteKey -Force } } }
    else { Write-Note "Kept $DataDir (config, stores, logs) and the database $dbFile. Use -RemoveData to delete it." }
    if ($DryRun) { Write-Host "Dry run finished: $($Script:Plan.Count) steps planned, nothing changed." -ForegroundColor Yellow } else { Write-Host "Uninstalled $ServiceName." -ForegroundColor Green }
  }
}

exit 0
