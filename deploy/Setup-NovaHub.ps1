<#
.SYNOPSIS
  Nova Hub setup: one offline installer for a new Windows server (install, upgrade or uninstall).

.DESCRIPTION
  Everything the Hub needs is in the package next to this script: a private CPython 3.12, the pip wheels, the built
  web UI and the PowerShell scripts. Nothing is downloaded and nothing is installed system-wide.

  Without -Silent it opens the setup wizard (Setup-NovaHubWizard.ps1; -Console asks in this window instead). With
  -Silent it uses the parameters and defaults below, asks nothing, and leaves the admin password to the first-run
  setup page (open https://localhost:<port>/ on the server itself).

  Setup asks nothing about domains or service accounts: the service always runs as the virtual account
  NT SERVICE\NovaHub. Domain/AD sign-in, service accounts and credential sets are configured later in the Hub.

  Every run writes a full log to C:\ProgramData\NovaHub\setup-<timestamp>.log (-LogDir to change) and prints its
  path on failure. A failed install is rolled back (the data folder is kept). An earlier install that did not finish
  is detected and removed before installing again; its
  data folder and certificate are reused. -Inspect shows what is installed and changes nothing.

  If the Hub is already installed (service NovaHub exists), setup upgrades it in place: the data folder
  (database, config, logs, backups, TLS files) is kept, the database is copied to <DataDir>\backups first, and a
  failed health check rolls the app back.

  Defaults
    InstallDir  C:\Program Files\Nova Hub              (python, venv, app, scripts)
    DataDir     D:\NovaHub when a fixed D: drive exists (database in D:\NovaHub\data), else C:\ProgramData\NovaHub
                (any folder on any local drive works: appsettings.Local.json, data\hub.db, logs, backups, tls)
    DatabaseDir <DataDir>\data (hub.db); a new or empty folder on any local fixed drive works
    Port        8443
    Tls         SelfSigned (new certificate in LocalMachine\My for this server's names); Thumbprint uses an existing one
    Service     NovaHub ("Nova Hub") as NT SERVICE\NovaHub (virtual account); -Silent -ServiceAccount takes a gMSA ('CORP\svc-hub$')
    Firewall    inbound TCP <Port> rule for Domain/Private profiles, from any address (-NoFirewall to skip)

.EXAMPLE
  .\Setup.cmd                                                     # setup wizard
.EXAMPLE
  .\Setup.cmd -Inspect                                            # what is installed (read-only, no elevation)
.EXAMPLE
  .\Setup.cmd -Silent -DataDir E:\NovaHub -Port 8443 -Tls Thumbprint -TlsThumbprint 0123...ABCD
.EXAMPLE
  .\Setup.cmd -Silent -ServiceAccount 'CORP\svc-hub$' -FirewallRemoteAddress 10.0.0.0/8
.EXAMPLE
  .\Setup.cmd -ReachDb D:\ReachCopy\Local.db       # also import Horizon Reach history (deploy\Import-HorizonReach.ps1)
.EXAMPLE
  .\Setup.cmd -Rollback                     # back to the previous version (links only); -To <release>, -RestoreDatabase
.EXAMPLE
  .\Setup.cmd -Uninstall                    # uninstall window; -Console asks in this window
  .\Setup.cmd -Uninstall -RemoveData -Silent
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
  [switch]$Silent,
  [switch]$Uninstall,
  [switch]$RemoveData,
  [string]$InstallDir = "",
  [string]$DataDir = "",
  [string]$DatabaseDir = "",
  [ValidateRange(0, 65535)][int]$Port = 0,
  [ValidateSet("", "SelfSigned", "Thumbprint", "None")][string]$Tls = "",
  [string]$TlsThumbprint = "",
  [string[]]$TlsDnsName = @(),
  [string]$ServiceAccount = "",
  [string[]]$FirewallRemoteAddress = @(),
  [switch]$NoFirewall,
  [switch]$SkipAdminPassword,
  [switch]$NoService,
  [string]$ReachDb = "",
  [string]$PackageDir = "",
  [switch]$Console,
  [switch]$Inspect,
  [switch]$Rollback,
  [string]$To = "",
  [switch]$RestoreDatabase,
  [switch]$Reinstall,
  [string]$LogDir = "",
  [string]$LogPath = ""
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$DryRun = [bool]$WhatIfPreference
$ServiceName = "NovaHub"
. (Join-Path $PSScriptRoot "NovaHub.Setup.ps1")

function Test-IsAdmin {
  $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Ask([string]$q, [string]$def) {
  if ($Silent) { return $def }
  $a = Read-Host -Prompt "$q [$def]"
  if ([string]::IsNullOrWhiteSpace($a)) { return $def } else { return $a.Trim().Trim('"') }
}
function AskYes([string]$q, [bool]$def) {
  if ($Silent) { return $def }
  $d = if ($def) { "Y/n" } else { "y/N" }
  $a = Read-Host -Prompt "$q [$d]"
  if ([string]::IsNullOrWhiteSpace($a)) { return $def }
  return ($a.Trim() -match "^(y|yes)$")
}
function Get-DefaultDataDir {
  try { $d = New-Object IO.DriveInfo("D"); if ($d.IsReady -and $d.DriveType -eq [IO.DriveType]::Fixed) { return "D:\NovaHub" } } catch { }
  return (Join-Path $env:ProgramData "NovaHub")
}
function Find-Package {
  foreach ($c in @($PackageDir, $PSScriptRoot, (Split-Path -Parent $PSScriptRoot))) {
    if ($c -and (Test-Path -LiteralPath (Join-Path $c "app\hhd\__main__.py")) -and (Test-Path -LiteralPath (Join-Path $c "wheelhouse"))) { return (Resolve-Path -LiteralPath $c).Path }
  }
  return $null
}
function Find-Installer([string]$pkg) {
  foreach ($c in @($(if ($pkg) { Join-Path $pkg "deploy\Install-NovaHub.ps1" }), (Join-Path $PSScriptRoot "Install-NovaHub.ps1"), (Join-Path $PSScriptRoot "deploy\Install-NovaHub.ps1"))) {
    if ($c -and (Test-Path -LiteralPath $c)) { return $c }
  }
  throw "Install-NovaHub.ps1 not found next to $PSCommandPath."
}

# --- elevation: relaunch this script elevated (interactive only), passing the same parameters -----------------
if ($Inspect) {
  $ErrorActionPreference = "SilentlyContinue"   # not elevated: the data folder can't be read
  $st = Get-HubInstallState -ServiceName $ServiceName -InstallDir $(if ($InstallDir) { $InstallDir } else { Join-Path $env:ProgramFiles "Nova Hub" })
  Format-HubInstallState $st | ForEach-Object { Write-Host $_ }
  $rs = Get-HubReleaseState $st.InstallDir
  Write-Host "  Layout      : $($rs.Layout)$(if ($rs.Current) { ' (' + $rs.Current + ')' })"
  foreach ($r in @(Get-HubReleases $st.InstallDir)) { Write-Host ("  Release     : {0} {1} {2}{3}" -f $(if ($r.Dir -ieq $rs.Current) { "*" } else { " " }), $r.Version, $r.Name, $(if (-not $r.Complete) { " (incomplete)" } else { "" })) }
  if (Test-HubKeepInstall $st) { Write-Host ""; Write-Host "Setup would upgrade it in place (data, settings and users kept)." -ForegroundColor Yellow }
  elseif ($st.Kind -eq "Partial") {
    Write-Host ""
    Write-Host "Setup would remove the unfinished install before installing again:" -ForegroundColor Yellow
    if ($st.Service) { Write-Host "  remove service   $($st.Service)" }
    if ($st.ArpKey) { Write-Host "  remove entry     $($st.ArpKey)" }
    if ($st.StartMenuLink) { Write-Host "  remove shortcut  $($st.StartMenuLink)" }
    if ($st.FirewallRule) { Write-Host "  remove rule      $($st.FirewallRule)" }
    if (Test-Path -LiteralPath $st.InstallDir) { Write-Host "  remove folder    $($st.InstallDir)" }
    if ($st.DataDir) { Write-Host "  keep and reuse   $($st.DataDir)" }
    if ($st.CertThumbprint) { Write-Host "  keep and reuse   certificate $($st.CertThumbprint)" }
  }
  exit 0
}
$UseWizard = -not $Silent -and -not $Console -and -not $Rollback -and -not $DryRun
if (-not $DryRun -and -not $NoService -and -not (Test-IsAdmin)) {
  if ($Silent) { throw "Run setup from an elevated prompt (Run as administrator)." }
  $argv = @("-NoProfile", "-ExecutionPolicy", "Bypass") + $(if ($UseWizard) { @("-WindowStyle", "Minimized") } else { @("-NoExit") }) + @("-File", "`"$PSCommandPath`"")
  foreach ($k in $PSBoundParameters.Keys) {
    $v = $PSBoundParameters[$k]
    if ($v -is [System.Management.Automation.SwitchParameter]) { if ($v) { $argv += "-$k" } }
    elseif ($v -is [array]) { $argv += "-$k"; $argv += (($v | ForEach-Object { "`"$_`"" }) -join ",") }
    else { $argv += "-$k"; $argv += "`"$v`"" }
  }
  Write-Host "Setup needs administrator rights; approve the Windows prompt to continue in a new window."
  $p = Start-Process -FilePath "powershell.exe" -ArgumentList $argv -Verb RunAs -Wait -PassThru
  exit $p.ExitCode
}

# --- setup wizard (the default without -Silent / -Console) ----------------------------------------------------
if ($UseWizard) {
  $wiz = Join-Path $PSScriptRoot "Setup-NovaHubWizard.ps1"
  $wa = @{ PackageDir = $(if ($PackageDir) { $PackageDir } else { "$(Find-Package)" }) }
  if ($LogDir) { $wa.LogDir = $LogDir }
  if ($Uninstall) { $wa.Uninstall = $true; if ($InstallDir) { $wa.InstallDir = $InstallDir }; if ($RemoveData) { $wa.RemoveData = $true } }
  & $wiz @wa
  $wc = $LASTEXITCODE
  if ($wc -ne 90) { exit $wc }
  if ($Uninstall) {
    # Apps & features starts this hidden, so the questions need a window of their own.
    $ca = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"", "-Uninstall", "-Console")
    if ($InstallDir) { $ca += @("-InstallDir", "`"$($InstallDir.TrimEnd('\'))`"") }
    if ($RemoveData) { $ca += "-RemoveData" }
    exit (Start-Process -FilePath "powershell.exe" -ArgumentList $ca -Wait -PassThru).ExitCode
  }
  Write-Warning "The setup window could not open on this server; continuing in this window."
}

# --- log of this run -----------------------------------------------------------------------------------------
$SetupLog = ""
if ($Uninstall -and -not $LogDir -and -not $LogPath) {
  $LogDir = Get-HubUninstallLogDir $(if ($DataDir) { $DataDir } else { (Get-HubInstallState -ServiceName $ServiceName -InstallDir $(if ($InstallDir) { $InstallDir } else { Join-Path $env:ProgramFiles "Nova Hub" })).DataDir })
}
if (-not $DryRun -or $LogDir -or $LogPath) { $SetupLog = Start-HubSetupLog $LogDir $LogPath }
trap {
  Write-Host "SETUP FAILED: $($_.Exception.Message)" -ForegroundColor Red
  Write-Host "    at $(Split-Path -Leaf "$($_.InvocationInfo.ScriptName)"):$($_.InvocationInfo.ScriptLineNumber): $("$($_.InvocationInfo.Line)".Trim())"
  if ($SetupLog) { Write-Host "Full log: $SetupLog" -ForegroundColor Yellow }
  try { Stop-Transcript | Out-Null } catch { }
  exit 1
}
function Exit-Setup([int]$code) {
  if ($code -and $SetupLog) { Write-Host "Setup failed (exit code $code). Full log: $SetupLog" -ForegroundColor Yellow }
  elseif ($SetupLog) { Write-Host "Setup log: $SetupLog" }
  try { Stop-Transcript | Out-Null } catch { }
  exit $code
}

# --- what is there already ----------------------------------------------------------------------------------
if (-not $InstallDir) { $InstallDir = Join-Path $env:ProgramFiles "Nova Hub" }
$state = $null
$stateFile = Join-Path $InstallDir "install.json"
if (Test-Path -LiteralPath $stateFile) { try { $state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json } catch { } }
if ($state -and $state.PSObject.Properties["ServiceName"] -and $state.ServiceName) { $ServiceName = "$($state.ServiceName)" }
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
$installed = [bool]$svc -or [bool]$state
$installer = $null
$KeepTlsPem = $null
$hubState = Get-HubInstallState -ServiceName $ServiceName -InstallDir $InstallDir

Write-Host ""
Write-Host "Nova Hub setup$(if ($DryRun) { ' (dry run: nothing is changed)' })" -ForegroundColor Cyan
Write-Host ""

if ($Uninstall) {
  $installer = Find-Installer (Find-Package)
  if (-not $installed) { Write-Host "Nova Hub is not installed in $InstallDir."; if (-not $DryRun) { Exit-Setup 0 } }
  $dd = if ($DataDir) { $DataDir } elseif ($state) { $state.DataDir } else { "(default)" }
  $rm = [bool]$RemoveData
  if (-not $Silent -and -not $RemoveData) { $rm = AskYes "Also delete the data folder $dd (database, config, logs, backups)? This can't be undone" $false }
  if (-not $Silent -and -not (AskYes "Uninstall Nova Hub from $InstallDir$(if ($rm) { ' and delete ' + $dd } else { ' (data kept)' })?" $true)) { Write-Host "Nothing changed."; Exit-Setup 1 }
  $a = @{ Uninstall = $true; InstallDir = $InstallDir; ServiceName = $ServiceName; WhatIf = $DryRun }
  if ($DataDir) { $a.DataDir = $DataDir }
  if ($rm) { $a.RemoveData = $true }
  if ($NoService) { $a.NoService = $true }
  & $installer @a
  Exit-Setup 0
}

if ($Rollback) {
  # Back to the previous version (links only; nothing is copied). Works from <InstallDir>\deploy without a package.
  $installer = Find-Installer (Find-Package)
  if (-not $installed) { Write-Host "Nova Hub is not installed in $InstallDir."; Exit-Setup 1 }
  if (-not $Silent -and -not (AskYes "Switch Nova Hub back to $(if ($To) { $To } else { 'the previous version' })$(if ($RestoreDatabase) { ' and restore the database backup taken before the upgrade' })?" $true)) { Write-Host "Nothing changed."; Exit-Setup 1 }
  $a = @{ Rollback = $true; InstallDir = $InstallDir; ServiceName = $ServiceName; WhatIf = $DryRun }
  if ($To) { $a.To = $To }
  if ($RestoreDatabase) { $a.RestoreDatabase = $true }
  if ($DataDir) { $a.DataDir = $DataDir }
  $global:LASTEXITCODE = 0
  & $installer @a
  $code = [int]$LASTEXITCODE
  Write-Host "Install-NovaHub.ps1 -Rollback exit code $code" -ForegroundColor $(if ($code) { "Red" } else { "Green" })
  Exit-Setup $code
}

$pkg = Find-Package
if (-not $pkg) { throw "No Nova Hub package found next to this script (expected app\, python\, wheelhouse\). Run Setup from the extracted installer folder." }
$installer = Find-Installer $pkg
$man = $null
try { $man = Get-Content -LiteralPath (Join-Path $pkg "manifest.json") -Raw | ConvertFrom-Json } catch { }
if ($man) { Write-Host "Package: $pkg  (commit $($man.commit), Python $($man.python), built $($man.builtAt))" }

# An unfinished install with a service or install.json and a database (or only venv\ lost) is upgraded in
# place: the upgrade builds a complete new release anyway. Remove + install again only with -Reinstall or when there is
# nothing to keep.
$keepInstall = (Test-HubKeepInstall $hubState) -and -not $Reinstall
if ($keepInstall) {
  Write-Host "An earlier install or upgrade did not finish ($($hubState.Reasons -join '; ')); upgrading it in place. Data, settings and users are kept." -ForegroundColor Yellow
  $installed = $true
  if (-not $DataDir -and -not $state -and $hubState.DataDir) { $DataDir = $hubState.DataDir }
}
if ($hubState.Kind -eq "Partial" -and -not $keepInstall) {
  # ------------------------------------------------------------------- unfinished earlier install: remove, then install
  Write-Host "An earlier install did not finish." -ForegroundColor Yellow
  Format-HubInstallState $hubState | ForEach-Object { Write-Host $_ }
  if (-not (AskYes "Remove it and install again? The data folder and certificate are kept and reused" $true)) { Write-Host "Nothing changed."; Exit-Setup 1 }
  $a = @{ Uninstall = $true; InstallDir = $InstallDir; ServiceName = $ServiceName; WhatIf = $DryRun }
  if ($hubState.DataDir) { $a.DataDir = $hubState.DataDir }
  & $installer @a
  if ($LASTEXITCODE) { Write-Warning "Removing the unfinished install failed (exit code $LASTEXITCODE)."; Exit-Setup $LASTEXITCODE }
  if (-not $DataDir -and $hubState.DataDir) { $DataDir = $hubState.DataDir }
  if (-not $Tls -and -not $TlsThumbprint -and $hubState.CertPem) { $Tls = "None"; $KeepTlsPem = @($hubState.CertPem, $hubState.CertKeyPem) }   # CA-issued pair
  elseif (-not $Tls -and -not $TlsThumbprint -and $hubState.CertThumbprint) { $Tls = "Thumbprint"; $TlsThumbprint = $hubState.CertThumbprint }
  if (-not $Port -and $hubState.Port -and $Silent) { $Port = $hubState.Port }
  $installed = $false; $state = $null
}

if ($installed) {
  # ---------------------------------------------------------------------------------------------- upgrade
  $dd = if ($DataDir) { $DataDir } elseif ($state) { $state.DataDir } else { "(from the service settings)" }
  Write-Host "Nova Hub is already installed in $InstallDir (data: $dd)."
  if (-not (AskYes "Upgrade it in place? The data folder is kept and the database is backed up first" $true)) { Write-Host "Nothing changed."; Exit-Setup 1 }
  $a = @{ Upgrade = $true; PackageDir = $pkg; InstallDir = $InstallDir; ServiceName = $ServiceName; WhatIf = $DryRun }
  if ($DataDir) { $a.DataDir = $DataDir }
  if ($Port) { $a.Port = $Port }
  if ($ServiceAccount) {
    throw "Changing -ServiceAccount during an upgrade is not supported. Omit it to preserve the installed service identity."
  }
  $caPem = if ($state -and $state.PSObject.Properties["TlsCertPem"] -and $state.TlsCertPem -and (Test-Path -LiteralPath "$($state.TlsCertPem)")) { "$($state.TlsCertPem)" } else { "" }
  if ($Tls -eq "SelfSigned" -and $caPem -and ((Test-HubPemSelfSigned $caPem) -eq $false)) {
    Write-Warning "Keeping the CA-issued certificate $caPem (Settings > Certificate); -Tls SelfSigned is ignored."
  }
  elseif ($Tls -eq "SelfSigned") { $a.SelfSignedTls = $true; if ($TlsDnsName) { $a.TlsDnsName = $TlsDnsName } }
  if ($Tls -eq "Thumbprint" -or $TlsThumbprint) { $a.TlsThumbprint = $TlsThumbprint }
  # Always moves to the service (a console or -NoService install gets it registered); only an explicit
  # -NoService on this run keeps files-only.
  if ($NoService) { $a.NoService = $true }
  elseif (-not $svc) { $a.AddService = $true; Write-Host "No NovaHub service yet: this upgrade registers and starts it (a console instance on the port is stopped)." }
  $global:LASTEXITCODE = 0
  & $installer @a
  $code = [int]$LASTEXITCODE
  Write-Host "Install-NovaHub.ps1 -Upgrade exit code $code`: $(Get-HubExitMeaning $code)" -ForegroundColor $(if ($code) { "Red" } else { "Green" })
  Exit-Setup $code
}

# -------------------------------------------------------------------------------------------------- install
if (-not $Silent) { Write-Host "Press Enter to keep the value in [brackets]." ; Write-Host "" }
$InstallDir = Ask "Program folder (python, venv, app)" $InstallDir
if (-not $DataDir) { $DataDir = Ask "Data folder (database, config, logs, backups; any drive)" (Get-DefaultDataDir) }
$DataDir = [IO.Path]::GetFullPath($DataDir)
if (-not $DatabaseDir) { $DatabaseDir = Ask "Database folder (hub.db)" "$((Get-HubDatabasePath $DataDir) | Split-Path -Parent)" }
$why = Test-HubDatabaseDir $DatabaseDir $InstallDir $DataDir
if ($why) { throw "Database folder ${DatabaseDir}: $why" }
$DatabaseDir = [IO.Path]::GetFullPath($DatabaseDir).TrimEnd('\')
if (-not [IO.Path]::IsPathRooted($DataDir) -or $DataDir.StartsWith("\\")) { throw "The data folder must be a local path such as D:\NovaHub." }
$drive = [IO.Path]::GetPathRoot($DataDir)
if (-not (Test-Path -LiteralPath $drive)) { throw "Drive $drive does not exist." }
if ($drive -ieq [IO.Path]::GetPathRoot($env:SystemRoot)) { Write-Warning "The data folder is on the system drive ($drive). Pass -DataDir D:\NovaHub (or another drive) to keep the database off it." }

if (-not $Port) { $Port = [int](Ask "HTTPS port" $(if ($hubState.ConsolePort) { "$($hubState.ConsolePort)" } else { "8443" })) }
if ($Port -lt 1 -or $Port -gt 65535) { throw "Port must be 1-65535." }
$busy = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
$hubConsole = @(Get-HubConsoleProcesses -Port $Port -ServiceName $ServiceName)
if ($busy -and $hubConsole.Count -and -not $NoService) { Write-Host "Nova Hub runs in a console on port $Port (process $($hubConsole[0].Id)); setup stops it and starts the service instead." }
elseif ($busy) { throw "Port $Port is already in use (PID $(@($busy)[0].OwningProcess)). Pick another with -Port." }
# An existing data folder keeps its certificate pair (<DataDir>\tls).
$tlsDir = Join-Path $DataDir "tls"
if (($Tls -eq "" -or $Tls -eq "SelfSigned") -and -not $TlsThumbprint -and -not $KeepTlsPem -and (Test-Path -LiteralPath (Join-Path $tlsDir "hub-cert.pem")) -and (Test-Path -LiteralPath (Join-Path $tlsDir "hub-key.pem"))) {
  $Tls = "None"; $KeepTlsPem = @((Join-Path $tlsDir "hub-cert.pem"), (Join-Path $tlsDir "hub-key.pem"))
  Write-Host "Keeping the certificate in $tlsDir."
}

if (-not $Tls) {
  if ($TlsThumbprint) { $Tls = "Thumbprint" }
  elseif ($Silent) { $Tls = "SelfSigned" }
  else {
    Write-Host ""
    Write-Host "Certificate:  1) create a self-signed certificate (default; browsers warn until you replace it)"
    Write-Host "              2) use a certificate already in Local Computer > Personal (CA-issued, recommended)"
    Write-Host "              3) none: plain HTTP (test only)"
    $c = Ask "Choose 1, 2 or 3" "1"
    $Tls = switch ($c) { "2" { "Thumbprint" } "3" { "None" } default { "SelfSigned" } }
  }
}
if ($Tls -eq "Thumbprint" -and -not $TlsThumbprint) {
  if ($Silent) { throw "-Tls Thumbprint needs -TlsThumbprint." }
  $certs = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) } | Sort-Object NotAfter -Descending)
  if (-not $certs.Count) { throw "No usable certificate (with private key, not expired) in Cert:\LocalMachine\My. Import one first, or choose self-signed." }
  for ($i = 0; $i -lt $certs.Count; $i++) { Write-Host ("  {0}) {1}  expires {2:yyyy-MM-dd}  {3}" -f ($i + 1), $certs[$i].Subject, $certs[$i].NotAfter, $certs[$i].Thumbprint) }
  $n = [int](Ask "Certificate number" "1")
  if ($n -lt 1 -or $n -gt $certs.Count) { throw "No certificate number $n." }
  $TlsThumbprint = $certs[$n - 1].Thumbprint
}
if ($Tls -eq "SelfSigned" -and -not $TlsDnsName -and -not $Silent) {
  $fq = $env:COMPUTERNAME; try { $fq = [System.Net.Dns]::GetHostEntry("").HostName } catch { }
  $names = Ask "Names on the self-signed certificate (comma separated)" "$env:COMPUTERNAME,$fq,localhost"
  $TlsDnsName = @($names -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
}

# No service account question: always the virtual account (domain and credentials are set up later in the Hub).
if ($ServiceAccount -and -not $Silent) { throw "-ServiceAccount is for silent installs only (-Silent)." }
$account = if ($NoService) { "" } else { Resolve-HubServiceAccount $ServiceName $ServiceAccount }
if (-not $NoService -and -not $NoFirewall -and -not $Silent) {
  $NoFirewall = -not (AskYes "Open TCP $Port in Windows Firewall (Domain and Private profiles)" $true)
  if (-not $NoFirewall -and -not $FirewallRemoteAddress) {
    $ra = Ask "Allowed remote addresses (comma separated, e.g. 10.0.0.0/8)" "Any"
    $FirewallRemoteAddress = @($ra -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ })
  }
}
if (-not $FirewallRemoteAddress) { $FirewallRemoteAddress = @("Any") }

$scheme = if ($Tls -eq "None" -and -not $KeepTlsPem) { "http" } else { "https" }
Write-Host ""
Write-Host "Summary" -ForegroundColor Cyan
Write-Host "  Program folder : $InstallDir"
Write-Host "  Data folder    : $DataDir"
Write-Host "  Database       : $(Join-Path $DatabaseDir 'hub.db')"
Write-Host "  Address        : ${scheme}://$($env:COMPUTERNAME):$Port/"
Write-Host "  Certificate    : $(if ($KeepTlsPem) { 'keep ' + $KeepTlsPem[0] } else { switch ($Tls) { 'SelfSigned' { 'new self-signed (' + $(if ($TlsDnsName) { $TlsDnsName -join ', ' } else { 'this server' }) + ')' } 'Thumbprint' { $TlsThumbprint } default { 'none (HTTP)' } } })"
if (-not $NoService) {
  Write-Host "  Service        : $ServiceName as $account (delayed auto start, restarts on failure)"
  Write-Host "  Firewall       : $(if ($NoFirewall) { 'no rule' } else { 'allow TCP ' + $Port + ' from ' + ($FirewallRemoteAddress -join ', ') })"
}
else { Write-Host "  Service        : none (-NoService: files only)" }
Write-Host ""
if (-not (AskYes "Install now" $true)) { Write-Host "Nothing changed."; Exit-Setup 1 }

$a = @{ PackageDir = $pkg; InstallDir = $InstallDir; ServiceName = $ServiceName; DataDir = $DataDir; DatabaseDir = $DatabaseDir; Port = $Port; FirewallRemoteAddress = $FirewallRemoteAddress; WhatIf = $DryRun }
if ($Tls -eq "SelfSigned") { $a.SelfSignedTls = $true; if ($TlsDnsName) { $a.TlsDnsName = $TlsDnsName } }
if ($Tls -eq "Thumbprint") { $a.TlsThumbprint = $TlsThumbprint }
if ($KeepTlsPem) { $a.TlsCertPem = $KeepTlsPem[0]; $a.TlsKeyPem = $KeepTlsPem[1] }
if ($ServiceAccount) { $a.ServiceAccount = $ServiceAccount }
if ($NoFirewall) { $a.NoFirewall = $true }
if ($NoService) { $a.NoService = $true }
$global:LASTEXITCODE = 0
& $installer @a
$code = [int]$LASTEXITCODE
if ($code) { Write-Host "Install-NovaHub.ps1 exit code $code`: $(Get-HubExitMeaning $code)" -ForegroundColor Red; Exit-Setup $code }

if ($DryRun) { Exit-Setup 0 }
if (Test-HubHasUsers $DataDir (Join-Path $InstallDir "venv\Scripts\python.exe")) {
  Write-Host ""
  Write-Host "The data folder $DataDir already has Hub users; First admin skipped (passwords unchanged)." -ForegroundColor Yellow
}
elseif ($NoService -or $Silent -or $SkipAdminPassword) {
  Write-Host ""
  Write-Host "Next: create the first admin. On this server open ${scheme}://localhost:$Port/ (first-run setup accepts local" -ForegroundColor Yellow
  Write-Host "connections only), or run: & `"$(Join-Path $InstallDir 'deploy\Set-NovaHubAdminPassword.ps1')`" -InstallDir `"$InstallDir`" -DataDir `"$DataDir`"" -ForegroundColor Yellow
}
else {
  Write-Host ""
  Write-Host "Create the first admin (user name: admin). The password is typed twice, never shown and never stored in clear text." -ForegroundColor Cyan
  $tries = 0
  while ($true) {
    try { & (Join-Path $InstallDir "deploy\Set-NovaHubAdminPassword.ps1") -InstallDir $InstallDir -DataDir $DataDir -ServiceName $ServiceName; break }
    catch {
      Write-Warning $_.Exception.Message; $tries++
      if ($tries -ge 3) { Write-Warning "Admin password not set. Use the first-run page on the server or run deploy\Set-NovaHubAdminPassword.ps1 later."; break }
    }
  }
}
if ($ReachDb) {
  Write-Host ""
  Write-Host "Importing Horizon Reach history from $ReachDb" -ForegroundColor Cyan
  try { & (Join-Path $InstallDir "deploy\Import-HorizonReach.ps1") -Source $ReachDb -InstallDir $InstallDir -DataDir $DataDir }
  catch { Write-Warning "Horizon Reach import: $($_.Exception.Message) Run deploy\Import-HorizonReach.ps1 later." }
}
Write-Host ""
Write-Host "Nova Hub is installed: ${scheme}://$($env:COMPUTERNAME):$Port/" -ForegroundColor Green
Write-Host "  Data, config, logs and backups: $DataDir"
Write-Host "  Uninstall: Settings > Apps > Nova Hub, or $(Join-Path $InstallDir 'deploy\Setup-NovaHub.ps1') -Uninstall"
Exit-Setup 0
