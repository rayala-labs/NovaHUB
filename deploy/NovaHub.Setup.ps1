# Shared helpers for Setup-NovaHub.ps1, Install-NovaHub.ps1 and the setup wizard (dot-sourced).
#  - Invoke-HubNative: every sc.exe / icacls / netsh / robocopy call goes through here. Windows PowerShell 5.1 drops empty
#    ("") arguments and mangles a quoted argument that ends in a backslash, so both are refused before the call, and the
#    exit code is checked so a failed call stops setup instead of being ignored.
#  - Get-HubSc*Args: the exact argument lists for sc.exe.
#  - Journal + Invoke-HubRollback: what this run created, undone in reverse order on failure (the data folder is kept).
#  - Get-HubInstallState: finds a finished, partial (failed) or absent install. Read-only; needs no elevation.

$Script:HubNativeRunner = { param([string]$exe, [string[]]$argv) & $exe @argv }

function Assert-HubNativeArgs([string]$exe, [string[]]$argv) {
  for ($i = 0; $i -lt $argv.Count; $i++) {
    $a = $argv[$i]
    if ($null -eq $a -or "$a".Trim() -eq "") { throw "Refusing to run $exe with an empty argument at position $i (Windows PowerShell 5.1 drops it): $($argv -join ' ')" }
    if ("$a" -match '\s' -and "$a".EndsWith('\')) { throw "Refusing to run $exe with an argument that has spaces and ends in '\' (PS 5.1 breaks its quoting): $a" }
    if ("$a" -match '^password=') { throw "Refusing to pass a password on a $exe command line." }
  }
}

function Invoke-HubNative([string]$exe, [string[]]$argv, [string]$what = "", [int[]]$okCodes = @(0)) {
  # Runs a native tool, logs the command and its output, and throws unless the exit code is in $okCodes.
  if (-not $what) { $what = "$exe $($argv -join ' ')" }
  Assert-HubNativeArgs $exe $argv
  Write-Host "    > $(Split-Path -Leaf $exe) $(($argv | ForEach-Object { if ("$_" -match '\s') { '"' + $_ + '"' } else { "$_" } }) -join ' ')"
  $eap = $ErrorActionPreference
  $ErrorActionPreference = "Continue"            # PS 5.1 turns native stderr into errors; keep them as text
  try {
    $global:LASTEXITCODE = 0
    $out = @(& $Script:HubNativeRunner $exe $argv 2>&1 | ForEach-Object { "$_" })
    $code = $LASTEXITCODE
  }
  finally { $ErrorActionPreference = $eap }
  foreach ($l in $out) { if ("$l".Trim()) { Write-Host "      $l" } }
  if ($okCodes -notcontains $code) { throw "$what failed (exit code $code): $((@($out) | Where-Object { "$_".Trim() }) -join ' ')" }
  return $code
}

function Invoke-HubCapture([string]$exe, [string[]]$argv) {
  # Runs a native tool (python, ...) without letting its stderr stop the script: Windows PowerShell 5.1 with
  # ErrorActionPreference Stop turns any stderr line (a logged WARNING) into a terminating NativeCommandError.
  # Never throws on the exit code; the caller checks .Code. LASTEXITCODE is reset first, so a stale robocopy 1-7 is never read.
  $eap = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    $global:LASTEXITCODE = 0
    $out = @(& $exe @argv 2>&1 | ForEach-Object { "$_" })
    $code = $LASTEXITCODE
  }
  finally { $ErrorActionPreference = $eap }
  return [pscustomobject]@{ Code = [int]$code; Out = @($out | Where-Object { "$_".Trim() }) }
}

function Get-HubExitMeaning([int]$code) {
  switch ($code) {
    0 { "OK" }
    1 { "stopped with an error (see the message above)" }
    2 { "upgrade failed its checks; rolled back to the previous version" }
    3 { "failed; changes made by this run were rolled back" }
    4 { "failed and the rollback did not finish; see ROLLBACK FAILED above" }
    5 { "stopped before changing anything (preflight or staging); the running version was not touched" }
    default { "unexpected exit code" }
  }
}

# --- exact argument lists ------------------------------------------------------------------------------------------
function Get-HubScStartArgs([string]$svc, [string]$displayName) { , @("config", $svc, "start=", "delayed-auto", "DisplayName=", $displayName) }
function Get-HubScAccountArgs([string]$svc, [string]$account) { , @("config", $svc, "obj=", $account) }   # no password argument, ever
function Get-HubScFailureArgs([string]$svc) { , @("failure", $svc, "reset=", "86400", "actions=", "restart/10000/restart/30000/restart/120000") }
function Get-HubScFailureFlagArgs([string]$svc) { , @("failureflag", $svc, "1") }
function Get-HubScDeleteArgs([string]$svc) { , @("delete", $svc) }
function Get-HubIcaclsGrantArgs([string]$path, [string]$account, [string]$rights) { , @($path.TrimEnd('\'), "/grant", "${account}:$rights", "/C", "/Q") }

function Resolve-HubServiceAccount([string]$serviceName, [string]$account) {
  # Default: the virtual account NT SERVICE\<service> (no password, no domain). -ServiceAccount (silent installs) may
  # name another virtual/built-in account or a gMSA ('CORP\svc-hub$'); accounts that need a password are refused,
  # because domain sign-in is set up later inside the Hub, not at install.
  if (-not $account) { return "NT SERVICE\$serviceName" }
  $a = $account.Trim()
  if ($a -match '^NT SERVICE\\[A-Za-z0-9_.-]+$') { return $a }
  if ($a -match '^NT AUTHORITY\\(LocalService|NetworkService)$') { return $a }
  if ($a -match '^[A-Za-z0-9_.-]+\\[A-Za-z0-9_.-]+\$$') { return $a }       # gMSA
  throw "Service account '$a' is not supported at install. Use the default virtual account (NT SERVICE\$serviceName) or a gMSA ending in '$'; domain accounts and credentials are set up later in Nova Hub."
}

# --- journal and rollback ------------------------------------------------------------------------------------------
$Script:HubJournal = New-Object System.Collections.Generic.List[object]
function Add-HubJournal([string]$kind, [string]$target) {
  # kind: folder | file | registry | cert | service | firewall | task
  $Script:HubJournal.Add([pscustomobject]@{ Kind = $kind; Target = $target })
}
function Invoke-HubRollback([string[]]$keep = @()) {
  # Undo, newest first, only what this run created. Paths under $keep (the data folder) are never removed.
  $n = $Script:HubJournal.Count
  if (-not $n) { Write-Host "Rollback: nothing to undo."; return 0 }
  Write-Host "Rollback: undoing $n change(s) made by this run" -ForegroundColor Yellow
  $failed = 0
  for ($i = $n - 1; $i -ge 0; $i--) {
    $j = $Script:HubJournal[$i]
    $t = $j.Target
    $kept = $false
    foreach ($k in $keep) {
      if (-not $k) { continue }
      $kk = $k.TrimEnd('\')
      # the data folder itself, anything inside it, and any parent folder that holds it
      if ($t.TrimEnd('\') -ieq $kk -or $t.StartsWith("$kk\", [StringComparison]::OrdinalIgnoreCase) -or $kk.StartsWith("$($t.TrimEnd('\'))\", [StringComparison]::OrdinalIgnoreCase)) { $kept = $true }
    }
    if ($kept -and $j.Kind -in @("folder", "file")) { Write-Host "    kept   $t (data folder)"; continue }
    try {
      switch ($j.Kind) {
        "service" {
          $s = Get-Service -Name $t -ErrorAction SilentlyContinue
          if ($s) {
            if ($s.Status -ne "Stopped") { Stop-Service -Name $t -Force -ErrorAction SilentlyContinue }
            [void](Invoke-HubNative "sc.exe" (Get-HubScDeleteArgs $t) "sc.exe delete $t")
          }
        }
        "firewall" { if (Get-NetFirewallRule -Name $t -ErrorAction SilentlyContinue) { Remove-NetFirewallRule -Name $t } }
        "cert" { if (Test-Path -LiteralPath $t) { Remove-Item -LiteralPath $t -Force } }
        "task" { if (Get-ScheduledTask -TaskName $t -TaskPath "\" -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $t -TaskPath "\" -Confirm:$false } }
        default { if (Test-HubJunction $t) { Remove-HubJunction $t } elseif (Test-Path -LiteralPath $t -PathType Container) { Remove-HubFolder $t $t } elseif (Test-Path -LiteralPath $t) { Remove-Item -LiteralPath $t -Force } }
      }
      Write-Host "    undone $($j.Kind) $t"
    }
    catch { $failed++; Write-Host "    FAILED to undo $($j.Kind) $t : $($_.Exception.Message)" -ForegroundColor Red }
  }
  $Script:HubJournal.Clear()
  return $failed
}

# --- what is installed ---------------------------------------------------------------------------------------------
function Get-HubPemThumbprint([string]$pem) {
  try {
    $t = [IO.File]::ReadAllText($pem)
    $m = [regex]::Match($t, '-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----', 'Singleline')
    if (-not $m.Success) { return "" }
    $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', '')))
    return $c.Thumbprint
  }
  catch { return "" }
}

function Test-HubPemSelfSigned([string]$pem) {
  # $true / $false for the first certificate in a PEM file, $null if it can't be read. (a CA-issued certificate
  # set in Settings > Certificate is kept by upgrades and repairs instead of being replaced by a self-signed one.)
  try {
    $t = [IO.File]::ReadAllText($pem)
    $m = [regex]::Match($t, '-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----', 'Singleline')
    if (-not $m.Success) { return $null }
    $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', '')))
    return ([Convert]::ToBase64String($c.IssuerName.RawData) -eq [Convert]::ToBase64String($c.SubjectName.RawData))
  }
  catch { return $null }
}

function Get-HubCertTaskSddl([string]$sddl, [string]$sid) {
  # The "<service> Certificate" task's DACL plus Read+Execute (GRGX: may start it, nothing else) for the service SID.
  if ($sid -notmatch '^S-1-[0-9-]+$') { throw "Not a SID: $sid" }
  $ace = "(A;;GRGX;;;$sid)"
  if ($sddl.Contains($ace)) { return $sddl }
  if ($sddl -match '^(.*?D:[A-Z]*)((\([^)]*\))*)(.*)$') { return $Matches[1] + $Matches[2] + $ace + $Matches[4] }
  return "$sddl" + "D:$ace"
}

function Get-HubInstallState([string]$ServiceName = "NovaHub", [string]$InstallDir = (Join-Path $env:ProgramFiles "Nova Hub"),
                             [string]$DisplayName = "Nova Hub") {
  # Kind: None | Installed | Partial. Partial = pieces of an install that never finished (for example the service is
  # registered but has no settings, still runs as LocalSystem, or install.json/venv is missing). Changes nothing.
  $r = [ordered]@{ Kind = "None"; ServiceName = $ServiceName; InstallDir = $InstallDir; Service = $null; ServiceState = ""; ServiceAccount = ""
    ServiceConfigured = $false; StateFile = ""; DataDir = ""; Port = 0; ArpKey = ""; StartMenuLink = ""; FirewallRule = ""
    CertThumbprint = ""; CertSubject = ""; CertPem = ""; CertKeyPem = ""; NoService = $false; ConsolePid = 0; ConsolePort = 0; Reasons = @() }
  $con = Find-HubConsoleInstance $ServiceName
  if ($con) { $r.ConsolePid = $con.Id; $r.ConsolePort = $con.Port }
  $svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
  $s = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
  if ($s) {
    $r.Service = $ServiceName; $r.ServiceState = "$($s.Status)"
    $k = Get-ItemProperty -Path $svcKey -ErrorAction SilentlyContinue
    if ($k) {
      if ($k.PSObject.Properties["ObjectName"]) { $r.ServiceAccount = "$($k.ObjectName)" }
      $r.ServiceConfigured = [bool]($k.PSObject.Properties["Environment"] -and @($k.Environment).Count)
    }
  }
  $sf = Join-Path $InstallDir "install.json"
  if (Test-Path -LiteralPath $sf) {
    $r.StateFile = $sf
    try {
      $j = Get-Content -LiteralPath $sf -Raw | ConvertFrom-Json
      if ($j.PSObject.Properties["DataDir"]) { $r.DataDir = "$($j.DataDir)" }
      if ($j.PSObject.Properties["Port"] -and $j.Port) { $r.Port = [int]$j.Port }
      if ($j.PSObject.Properties["NoService"] -and $j.NoService) { $r.NoService = $true }
    } catch { }
  }
  if (-not $r.DataDir -and $s -and $k -and $k.PSObject.Properties["Environment"]) {
    foreach ($l in @($k.Environment)) { if ("$l" -like "HHD_CONFIG=*") { $r.DataDir = Split-Path -Parent "$l".Substring(11) } }   # No install.json
  }
  $arp = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$ServiceName"
  if (Test-Path -LiteralPath $arp) { $r.ArpKey = $arp }
  $lnk = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\$DisplayName.url"
  if (Test-Path -LiteralPath $lnk) { $r.StartMenuLink = $lnk }
  try { if (Get-NetFirewallRule -Name "$ServiceName-In-TCP" -ErrorAction SilentlyContinue) { $r.FirewallRule = "$ServiceName-In-TCP" } } catch { }
  # Certificate to reuse: the one exported to <DataDir>\tls, else the newest "Nova Hub (self-signed)" with its key.
  $tp = ""
  if ($r.DataDir) { $pem = Join-Path $r.DataDir "tls\hub-cert.pem"; if (Test-Path -LiteralPath $pem) { $tp = Get-HubPemThumbprint $pem } }
  $certs = @(Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue | Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) })
  $c = $null
  if ($tp) { $c = $certs | Where-Object { $_.Thumbprint -eq $tp } | Select-Object -First 1 }
  if (-not $c) { $c = $certs | Where-Object { $_.FriendlyName -eq "Nova Hub (self-signed)" } | Sort-Object NotAfter -Descending | Select-Object -First 1 }
  if ($c) { $r.CertThumbprint = $c.Thumbprint; $r.CertSubject = $c.Subject }
  # A CA-issued pair in <DataDir>\tls (store or PFX, see Set-NovaHubCertificate.ps1) is reused as the files.
  if ($r.DataDir) {
    $pem = Join-Path $r.DataDir "tls\hub-cert.pem"; $key = Join-Path $r.DataDir "tls\hub-key.pem"
    if ((Test-Path -LiteralPath $pem) -and (Test-Path -LiteralPath $key) -and ((Test-HubPemSelfSigned $pem) -eq $false)) { $r.CertPem = $pem; $r.CertKeyPem = $key }
  }

  $venvOk = Test-Path -LiteralPath (Join-Path $InstallDir "venv\Scripts\python.exe")
  $reasons = @()
  if ($s) {
    if (-not $r.ServiceConfigured) { $reasons += "service has no settings" }
    if ($r.ServiceAccount -ieq "LocalSystem") { $reasons += "service runs as LocalSystem" }
    if (-not $r.StateFile) { $reasons += "no install.json" }
    if (-not $venvOk) { $reasons += "no venv" }
  }
  elseif ($r.NoService -and $venvOk -and -not ($r.ArpKey -or $r.StartMenuLink -or $r.FirewallRule)) { }   # -NoService install
  elseif ($r.StateFile -or $r.ArpKey -or $r.StartMenuLink -or $r.FirewallRule) {
    $reasons += "no service"
  }
  $r.Reasons = $reasons
  if ($s -and -not $reasons.Count) { $r.Kind = "Installed" }
  elseif ($reasons.Count) { $r.Kind = "Partial" }
  elseif ($r.StateFile) { $r.Kind = "Installed" }   # -NoService file-only install
  return [pscustomobject]$r
}

function Test-HubVenvOnly($st) {
  # Service + install.json present and only venv\ missing (an upgrade stopped while rebuilding it): upgrade, not reinstall.
  return [bool]($st -and $st.Kind -eq "Partial" -and $st.Service -and $st.StateFile -and @($st.Reasons).Count -eq 1 -and @($st.Reasons)[0] -eq "no venv")
}

function Get-HubDatabasePath([string]$DataDir) {
  # The path in <DataDir>\appsettings.Local.json (Reach:Alarms:DatabasePath), else <DataDir>\data\hub.db. The app reads the same setting.
  $cfg = Join-Path $DataDir "appsettings.Local.json"
  if (Test-Path -LiteralPath $cfg) {
    $j = $null
    try { $j = Get-Content -LiteralPath $cfg -Raw | ConvertFrom-Json } catch { throw "Could not read ${cfg}: $($_.Exception.Message)" }
    foreach ($n in @("Reach", "Alarms", "DatabasePath")) { if ($null -ne $j -and $j.PSObject.Properties[$n]) { $j = $j.$n } else { $j = $null } }
    if ("$j".Trim()) { return [Environment]::ExpandEnvironmentVariables("$j".Trim()) }
  }
  return (Join-Path $DataDir "data\hub.db")
}

function Test-HubDatabaseDir([string]$Dir, [string]$InstallDir, [string]$DataDir) {
  # "" when $Dir can hold the database, else the reason. Setup replaces the folder's permissions, so only a new or empty
  # folder, or one that already holds hub.db, is accepted; never a drive root or a program / Windows folder.
  $d = $Dir.Trim().TrimEnd('\')
  if ($d -notmatch '^[A-Za-z]:\\[^\\]') { return "Enter a local folder, for example E:\NovaHubDB." }
  try { $d = [IO.Path]::GetFullPath($d).TrimEnd('\') } catch { return "Folder name is not valid." }
  if ($d -ieq (Join-Path $DataDir "data")) { return "" }
  $di = $null; try { $di = New-Object IO.DriveInfo([IO.Path]::GetPathRoot($d)) } catch { }
  if (-not $di -or -not $di.IsReady -or $di.DriveType -ne [IO.DriveType]::Fixed) { return "Choose a folder on a local fixed drive." }
  foreach ($x in @($InstallDir, $env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $DataDir)) {
    if (-not $x) { continue }
    $x = $x.TrimEnd('\')
    if ($d -ieq $x -or $d.StartsWith("$x\", [StringComparison]::OrdinalIgnoreCase)) { return "Choose a folder outside $x." }
    if ($x.StartsWith("$d\", [StringComparison]::OrdinalIgnoreCase)) { return "Folder contains $x." }
  }
  if (Test-Path -LiteralPath $d) {
    $item = Get-Item -LiteralPath $d -Force
    if (-not $item.PSIsContainer) { return "That path is a file." }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return "Choose a real folder, not a link." }
    if (@(Get-ChildItem -LiteralPath $d -Force).Count -and -not (Test-Path -LiteralPath (Join-Path $d "hub.db"))) { return "Database folder is not empty." }
  }
  return ""
}

function Set-HubOwner([string]$Path, [string]$OwnerSid) {
  $now = try { (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value } catch { "" }
  if ($now -ne $OwnerSid) { [void](Invoke-HubNative "icacls.exe" @($Path, "/setowner", "*$OwnerSid", "/Q") "icacls owner $Path") }
}

function Protect-HubFolder([string]$Dir, [string]$OwnerSid, [string[]]$FullSids) {
  # Replaces the owner and permissions of $Dir itself; what is inside inherits them and keeps its own explicit grants.
  $sec = New-Object Security.AccessControl.DirectorySecurity
  $sec.SetAccessRuleProtection($true, $false)
  foreach ($s in $FullSids) {
    $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($s)), "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")))
  }
  if ((Get-Item -LiteralPath $Dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$Dir is a link. Choose a real folder." }
  Set-HubOwner $Dir $OwnerSid
  [IO.Directory]::SetAccessControl($Dir, $sec)
}

function Test-HubDataDir([string]$Dir) {
  # "" when $Dir can be the data folder, else the reason. Setup replaces its permissions and uninstall can delete it, so
  # only a new or empty folder, or one Nova Hub already used, is accepted.
  $why = Test-HubDataDirRemovable $Dir
  if ($why) { return $why }
  if (-not (Test-Path -LiteralPath $Dir)) { return "" }
  $item = Get-Item -LiteralPath $Dir -Force
  if (-not $item.PSIsContainer) { return "That path is a file." }
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return "Choose a real folder, not a link." }
  if (Test-Path -LiteralPath (Join-Path $Dir "appsettings.Local.json")) { return "" }
  $own = @("data", "logs", "backups", "tls", "updates", ".rollback-quarantine")
  if (@(Get-ChildItem -LiteralPath $Dir -Force | Where-Object { $own -notcontains $_.Name -and $_.Name -notlike "setup-*.log" }).Count) { return "Data folder is not empty." }
  return ""
}

function Protect-HubDatabaseDir([string]$Dir, [string]$OwnerSid, [string[]]$FullSids) {
  # Replaces the owner and every permission on $Dir with $FullSids: Full, then makes what is already inside inherit only
  # that. Permissions left on a reused folder or its files would otherwise still open the database.
  Protect-HubFolder $Dir $OwnerSid $FullSids
  $todo = New-Object Collections.Generic.Queue[string]
  $todo.Enqueue($Dir)
  while ($todo.Count) {
    foreach ($i in @(Get-ChildItem -LiteralPath $todo.Dequeue() -Force -ErrorAction Stop)) {
      if ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$($i.FullName) is a link. Remove it or choose another database folder." }
      Set-HubOwner $i.FullName $OwnerSid
      [void](Invoke-HubNative "icacls.exe" @($i.FullName, "/reset", "/Q") "icacls reset $($i.FullName)")
      if ($i.PSIsContainer) { $todo.Enqueue($i.FullName) }
    }
  }
}

function Test-HubHasData($st) {
  # A data folder with a database is an install to keep.
  if (-not $st -or -not $st.DataDir) { return $false }
  return [bool](Test-Path -LiteralPath (Get-HubDatabasePath $st.DataDir))
}

function Test-HubKeepInstall($st) {
  # An unfinished install that has a service or install.json plus a database (or only lost venv\) is upgraded in
  # place (a new release is built anyway); it is never removed and installed again, and First admin never runs on it.
  return [bool]($st -and $st.Kind -eq "Partial" -and ($st.Service -or $st.StateFile) -and ((Test-HubVenvOnly $st) -or (Test-HubHasData $st)))
}

function Test-HubHasUsers([string]$DataDir, [string]$Python, [string]$Db = "") {
  # True when the built-in admin already has a password (First admin must not run). The app creates the admin row without
  # one, so rows alone mean nothing. Unknown counts as true.
  if (-not $Db) { $Db = Get-HubDatabasePath $DataDir }
  if (-not (Test-Path -LiteralPath $Db)) { return $false }
  if (-not $Python -or -not (Test-Path -LiteralPath $Python)) { return $true }
  $code = "import sqlite3,sys;c=sqlite3.connect(sys.argv[1]);t=c.execute('select count(*) from sqlite_master where name=?',('app_users',)).fetchone()[0];print(c.execute('select count(*) from app_users where username=? and length(password_hash)>0',('admin',)).fetchone()[0] if t else 0)"
  $r = Invoke-HubCapture $Python @("-c", $code, $Db)
  if ($r.Code -ne 0) { return $true }
  $n = 0
  if (-not [int]::TryParse("$(@($r.Out)[-1])".Trim(), [ref]$n)) { return $true }
  return $n -gt 0
}

function Format-HubInstallState($st) {
  $l = @("Install state : $($st.Kind)$(if ($st.Reasons.Count) { ' (' + ($st.Reasons -join '; ') + ')' })")
  if ($st.Service) { $l += "  Service     : $($st.Service), $($st.ServiceState), $($st.ServiceAccount)$(if (-not $st.ServiceConfigured) { ', no settings' })" }
  if ($st.StateFile) { $l += "  Program     : $($st.InstallDir)" }
  if ($st.DataDir) { $l += "  Data        : $($st.DataDir) (kept and reused)" }
  if ($st.ArpKey) { $l += "  Apps entry  : $($st.ArpKey)" }
  if ($st.StartMenuLink) { $l += "  Shortcut    : $($st.StartMenuLink)" }
  if ($st.FirewallRule) { $l += "  Firewall    : $($st.FirewallRule)" }
  if ($st.CertThumbprint) { $l += "  Certificate : $($st.CertSubject) $($st.CertThumbprint) (kept and reused)" }
  return $l
}

function Remove-HubOldFiles([string]$dir, [string]$filter, [int]$keep = 5) {
  # Keeps the newest $keep files matching $filter in $dir (setup / certificate-change / rotated service logs), removes the rest.
  # Never throws: a locked or missing file must not stop an install.
  if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { return }
  try {
    Get-ChildItem -LiteralPath $dir -Filter $filter -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime, Name -Descending |
      Select-Object -Skip $keep | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
  }
  catch { Write-Verbose "Clean-up of $filter in ${dir}: $($_.Exception.Message)" }
}

function Clear-HubOldLogs([string]$logDir, [int]$keep = 5) {
  # The log folder keeps the newest $keep of each kind: setup, certificate change, NSSM-rotated service output.
  foreach ($f in @("setup-*.log", "cert-change-*.log", "service-stdout-*.log", "service-stderr-*.log")) { Remove-HubOldFiles $logDir $f $keep }
}

function Get-HubUninstallLogDir([string]$DataDir) {
  # "" = the usual folder. When that folder is the data folder (or inside it) the open log would block deleting the data.
  $d = "$DataDir".TrimEnd('\'); $l = Join-Path $env:ProgramData "NovaHub"
  if ($d -and "$l\".StartsWith("$d\", [StringComparison]::OrdinalIgnoreCase)) { return $env:TEMP }
  return ""
}

function Test-HubDataDirRemovable([string]$DataDir) {
  # "" when the folder may be deleted, else the reason: never a drive root, or a folder that is or holds a Windows folder.
  $d = "$DataDir".Trim().TrimEnd('\')
  if ($d -notmatch '^[A-Za-z]:\\[^\\]') { return "$DataDir is not a folder on a local drive." }
  $d = [IO.Path]::GetFullPath($d).TrimEnd('\')
  if ($d -match '^[A-Za-z]:$') { return "$DataDir is a drive root." }
  foreach ($x in @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:USERPROFILE, $env:PUBLIC)) {
    if ($x -and "$($x.TrimEnd('\'))\".StartsWith("$d\", [StringComparison]::OrdinalIgnoreCase)) { return "$d holds $x." }
  }
  if ("$d\".StartsWith("$($env:SystemRoot.TrimEnd('\'))\", [StringComparison]::OrdinalIgnoreCase)) { return "$d is inside $env:SystemRoot." }
  return ""
}

function Start-HubSetupLog([string]$dir = "", [string]$file = "") {
  # Full log of every run: C:\ProgramData\NovaHub\setup-<timestamp>.log (or -LogDir / -LogPath). Returns the path.
  # The newest 5 setup logs are kept (the one started here counts as one).
  if ($file) { $dir = Split-Path -Parent $file }
  if (-not $dir) { $dir = Join-Path $env:ProgramData "NovaHub" }
  if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
  if (-not $file) { Remove-HubOldFiles $dir "setup-*.log" 4 }
  $p = if ($file) { $file } else { Join-Path $dir ("setup-{0}.log" -f (Get-Date -Format "yyyyMMdd-HHmmss")) }
  try { Start-Transcript -LiteralPath $p -Append -Force | Out-Null } catch { Write-Warning "Could not start the setup log ${p}: $($_.Exception.Message)" }
  return $p
}

# --- pywin32 service host -------------------------------------------------------------------------------------------
# pywin32 311 moves pythonservice.exe from site-packages\win32 to the venv root on "install", but python312.dll stays in
# the private runtime folder. A service has no PATH entry for that folder, so the host failed to load
# (0xC0000135 STATUS_DLL_NOT_FOUND) and SCM only said 7000/7009 "did not respond in a timely fashion".
$Script:HubHostDlls = @("python312.dll", "python3.dll", "pywintypes312.dll", "pythoncom312.dll")

function Get-HubServiceExePath([string]$imagePath) {
  # The executable of a service ImagePath: "C:\Program Files\x\a.exe" -arg, or C:\x\a.exe -arg.
  if (-not $imagePath) { return "" }
  $p = $imagePath.Trim()
  if ($p.StartsWith('"')) { $end = $p.IndexOf('"', 1); if ($end -gt 1) { return $p.Substring(1, $end - 1) }; return $p.Trim('"') }
  $i = $p.IndexOf(".exe", [StringComparison]::OrdinalIgnoreCase)
  if ($i -ge 0) { return $p.Substring(0, $i + 4) }
  return ($p -split '\s+')[0]
}

function Get-HubHostDllSources([string]$pyHome, [string]$sitePackages) {
  # Where each DLL the host needs comes from: the private runtime and pywin32_system32.
  $src = [ordered]@{}
  foreach ($n in $Script:HubHostDlls) {
    foreach ($d in @($pyHome, (Join-Path $sitePackages "pywin32_system32"))) {
      $f = Join-Path $d $n
      if (-not $src.Contains($n) -and (Test-Path -LiteralPath $f)) { $src[$n] = $f }
    }
  }
  return $src
}

function Get-HubMissingHostDlls([string]$exeDir, [string[]]$names = @("python312.dll", "python3.dll", "pywintypes312.dll")) {
  , @($names | Where-Object { -not (Test-Path -LiteralPath (Join-Path $exeDir $_)) })
}

function Test-HubServiceHost([string]$exe, [hashtable]$envVars = @{}) {
  # Starts the host the way SCM does (no PATH to the runtime) with a service name that doesn't exist: it loads
  # python312.dll + pywin32, reports the missing PythonClass and exits. Code 0xC0000135 (-1073741515) = a DLL is missing.
  # Its output on success is expected noise ("Could not find the service's PythonClass entry", 1814, 0xC0000080), so
  # setup only prints "loads OK"; the raw output is kept in .Output for a failure message.
  $saved = @{}
  $vars = @{ PATH = "$env:SystemRoot\System32;$env:SystemRoot" } + $envVars
  foreach ($k in $vars.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k, "Process"); [Environment]::SetEnvironmentVariable($k, $vars[$k], "Process") }
  $eap = $ErrorActionPreference; $ErrorActionPreference = "Continue"
  try { $global:LASTEXITCODE = 0; $out = @(& $exe -debug "NovaHubHostSelfCheck" 2>&1 | ForEach-Object { "$_" }); $code = $LASTEXITCODE }
  catch { $out = @("$($_.Exception.Message)"); $code = -1 }
  finally {
    $ErrorActionPreference = $eap
    foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k], "Process") }
  }
  $text = (($out -join " ") -replace "`0", "" -replace '\s+', " ").Trim()   # pythonservice.exe -debug writes UTF-16
  return [pscustomobject]@{ Ok = ($code -eq 0 -and $text -match "PythonClass"); Code = $code; Output = $text; Meaning = (Get-HubExitCodeMeaning $code) }
}

function Get-HubExitCodeMeaning([long]$code) {
  # NTSTATUS codes come back negative from PS 5.1 ($LASTEXITCODE is Int32), so compare unsigned values.
  $u = if ($code -lt 0) { $code + 4294967296 } else { $code }
  $known = @{
    "3221225781" = "a DLL the service host needs was not found (python312.dll / pywintypes312.dll next to pythonservice.exe)"   # 0xC0000135
    "3221225477" = "the service host crashed (access violation)"                                                              # 0xC0000005
    "3221225794" = "the service host could not initialise (DLL init failed)"                                                  # 0xC0000142
    "5"          = "access denied"
    "1053"       = "the service did not connect to the Service Control Manager in time (host exited or hung before starting)"
    "1069"       = "the service could not log on with its account"
    "10048"      = "the port is already in use"
  }
  if ($known.ContainsKey("$u")) { return $known["$u"] }
  return ""
}

function Get-HubServiceStartFailure([string]$svc, [string]$displayName, [datetime]$since, [string]$logDir = "",
                                     [scriptblock]$EventSource = { param($f) Get-WinEvent -FilterHashtable $f -ErrorAction SilentlyContinue },
                                     [scriptblock]$ScQuery = { param($s) & sc.exe queryex $s 2>&1 | ForEach-Object { "$_" } }) {
  # Why a service did not start: SCM events, Python/crash events, the service's exit codes and the app log tail.
  # Read-only. Each line goes into the setup log.
  $lines = New-Object System.Collections.Generic.List[string]
  $names = @($svc, $displayName) | Where-Object { $_ } | ForEach-Object { [regex]::Escape($_) }
  $rx = "(" + ($names -join "|") + "|pythonservice)"
  $start = $since.AddSeconds(-5)
  foreach ($e in @(& $EventSource @{ LogName = "System"; ProviderName = "Service Control Manager"; StartTime = $start })) {
    if ($e -and @(7000, 7009, 7011, 7022, 7023, 7024, 7031, 7034, 7038, 7041) -contains [int]$e.Id -and "$($e.Message)" -match $rx) {
      $lines.Add(("System {0} {1:HH:mm:ss}: {2}" -f $e.Id, $e.TimeCreated, ("$($e.Message)" -replace '\s+', ' ').Trim()))
    }
  }
  foreach ($e in @(& $EventSource @{ LogName = "Application"; StartTime = $start })) {
    if ($e -and "$($e.ProviderName)" -match "Python|Application Error|Windows Error Reporting|SideBySide|\.NET" -and "$($e.Message)" -match "$rx|python") {
      $m = ("$($e.Message)" -replace '\s+', ' ').Trim(); if ($m.Length -gt 600) { $m = $m.Substring(0, 600) + "..." }
      $lines.Add(("Application {0} {1} {2:HH:mm:ss}: {3}" -f $e.ProviderName, $e.Id, $e.TimeCreated, $m))
    }
  }
  $q = @(& $ScQuery $svc)
  foreach ($l in $q) {
    if ("$l" -match '(WIN32_EXIT_CODE|SERVICE_EXIT_CODE)\s*:\s*(\d+)') {
      $lines.Add("sc queryex: $("$l".Trim())")
      $mean = Get-HubExitCodeMeaning ([long]$Matches[2]); if ($mean) { $lines.Add("  meaning: $mean") }
    }
  }
  if ($logDir) {
    foreach ($f in @("service-stderr.log", "helpdesk.log")) {
      $p = Join-Path $logDir $f
      if ((Test-Path -LiteralPath $p) -and (Get-Item -LiteralPath $p).LastWriteTime -ge $start) {
        foreach ($l in @(Get-Content -LiteralPath $p -Tail 15)) { $lines.Add("${f}: $l") }
      }
    }
  }
  if (-not $lines.Count) { $lines.Add("No event-log entries or exit codes found for $svc since $($since.ToString('HH:mm:ss')).") }
  return , $lines.ToArray()
}

# --- local health probe ----------------------------------------------------------------------------------------------
# A PowerShell scriptblock used as ServerCertificateValidationCallback runs on a .NET thread without a runspace and every
# https request fails. The callback is therefore compiled C#, set on the one request (not process-wide), and accepts only
# the certificate setup just created or reused (by thumbprint).
function Initialize-HubHealthProbe {
  if (-not ("NovaHub.HealthProbe" -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
namespace NovaHub {
  public static class HealthProbe {
    public static bool PinMatches(X509Certificate cert, string pin) {
      if (cert == null || String.IsNullOrEmpty(pin)) return false;
      string tp = new X509Certificate2(cert).Thumbprint;
      return String.Equals(tp, pin.Replace(" ", ""), StringComparison.OrdinalIgnoreCase);
    }
    // GET url; returns the HTTP status (also for 4xx/5xx). https: only the certificate with thumbprint pin is accepted.
    public static int Get(string url, string pin, int timeoutMs) {
      HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
      req.Timeout = timeoutMs;
      req.ReadWriteTimeout = timeoutMs;
      req.Proxy = null;
      req.KeepAlive = false;
      if (url.StartsWith("https:", StringComparison.OrdinalIgnoreCase)) {
        req.ServerCertificateValidationCallback = delegate(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { return PinMatches(c, pin); };
      }
      try {
        using (HttpWebResponse r = (HttpWebResponse)req.GetResponse()) {
          using (StreamReader sr = new StreamReader(r.GetResponseStream())) { sr.ReadToEnd(); }
          return (int)r.StatusCode;
        }
      }
      catch (WebException ex) {
        HttpWebResponse r = ex.Response as HttpWebResponse;
        if (r == null) throw;
        int code = (int)r.StatusCode;
        r.Close();
        return code;
      }
    }
  }
}
'@
  }
  # uvicorn/OpenSSL only speaks TLS 1.2+; .NET 4.x in PS 5.1 can default to TLS 1.0 depending on registry settings.
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}

function Get-HubExceptionChain($err) {
  # "WebException: ... <- AuthenticationException: ..." (outer to inner), one line.
  $e = if ($err -is [System.Management.Automation.ErrorRecord]) { $err.Exception } else { $err }
  $parts = New-Object System.Collections.Generic.List[string]
  while ($e) {
    if ($e -is [System.Management.Automation.MethodInvocationException] -and $e.InnerException) { $e = $e.InnerException; continue }
    $parts.Add("$($e.GetType().Name): $(($e.Message -replace '\s+', ' ').Trim())"); $e = $e.InnerException
  }
  return ($parts -join " <- ")
}

function Test-HubHealth([string]$url, [string]$pin = "", [int]$timeoutSeconds = 60, [int]$intervalSeconds = 2) {
  # Polls until HTTP 200 or the timeout. Each distinct error is written once (not once per attempt).
  Initialize-HubHealthProbe
  $deadline = (Get-Date).AddSeconds($timeoutSeconds)
  $n = 0; $last = ""; $status = 0
  do {
    $n++
    try {
      $status = [NovaHub.HealthProbe]::Get($url, $pin, 5000)
      if ($status -eq 200) { return [pscustomobject]@{ Ok = $true; Status = 200; Attempts = $n; LastError = $last } }
      $msg = "HTTP $status"
    }
    catch { $msg = Get-HubExceptionChain $_ }
    if ($msg -ne $last) { Write-Host "    Health probe attempt ${n}: $msg (retrying until $($deadline.ToString('HH:mm:ss')))"; $last = $msg }
    if ((Get-Date) -lt $deadline) { Start-Sleep -Seconds $intervalSeconds }
  } while ((Get-Date) -lt $deadline)
  return [pscustomobject]@{ Ok = $false; Status = $status; Attempts = $n; LastError = $last }
}

# ------------------------------------------------------------------------------------------ processes holding the program folder
function Get-HubInstallProcesses([string]$InstallDir) {
  # Processes whose executable is inside the program folder (pythonservice.exe / python.exe from python\ or venv\).
  # A service can report Stopped while its process is still exiting; those keep venv\ locked.
  $root = $InstallDir.TrimEnd('\') + '\'
  $out = @()
  foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
    $exe = "$($p.ExecutablePath)"
    if ($exe -and $exe.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -and [int]$p.ProcessId -ne $PID) {
      $out += [pscustomobject]@{ Id = [int]$p.ProcessId; Name = $p.Name; Path = $exe }
    }
  }
  return $out
}

function Wait-HubInstallProcesses([string]$InstallDir, [int]$waitSeconds = 60, [int]$killWaitSeconds = 15) {
  # Waits for the program folder's processes to exit, then ends any left. Returns the processes still running ([] = free).
  $deadline = (Get-Date).AddSeconds($waitSeconds)
  $left = @(Get-HubInstallProcesses $InstallDir)
  while ($left.Count -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500; $left = @(Get-HubInstallProcesses $InstallDir) }
  if (-not $left.Count) { return }
  foreach ($p in $left) {
    Write-Host "    Ending process still running from ${InstallDir}: $($p.Name) (process $($p.Id)) $($p.Path)"
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
  }
  $deadline = (Get-Date).AddSeconds($killWaitSeconds)
  do { Start-Sleep -Milliseconds 500; $left = @(Get-HubInstallProcesses $InstallDir) } while ($left.Count -and (Get-Date) -lt $deadline)
  return $left
}

function Remove-HubFolder([string]$Path, [string]$InstallDir, [int]$tries = 5) {
  # Remove-Item -Recurse with retries (antivirus scans, a process still exiting); the last error names what holds the folder.
  # Junctions are unlinked first and never recursed into (Remove-Item -Recurse on a junction can empty its target).
  if (Test-HubJunction $Path) { Remove-HubJunction $Path; return }
  if (Test-Path -LiteralPath $Path) {
    foreach ($c in @(Get-ChildItem -LiteralPath $Path -Force -Directory -ErrorAction SilentlyContinue)) { if (Test-HubJunction $c.FullName) { Remove-HubJunction $c.FullName } }
  }
  for ($i = 1; $i -le $tries; $i++) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    try { Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop; return }
    catch {
      if ($i -eq $tries) {
        $held = @(Get-HubInstallProcesses $InstallDir | ForEach-Object { "$($_.Name) $($_.Id)" }) -join ", "
        throw "Cannot remove $Path after $tries tries: $($_.Exception.Message)$(if ($held) { " Still running from ${InstallDir}: $held." })"
      }
      [void](Wait-HubInstallProcesses $InstallDir 5 10)
      Start-Sleep -Seconds 2
    }
  }
}

# ------------------------------------------------------------------------------------------ side-by-side releases
# <InstallDir>\releases\<yyyyMMdd-HHmmss>-<version>\{python,venv,app} holds each version; <InstallDir>\python, venv and app
# are junctions to the running one. An upgrade builds the new release next to the running one, then re-points the three
# links; rollback re-points them back. No program file of the previous version is overwritten or deleted on the way.
$Script:HubReleaseParts = @("python", "venv", "app")

function Test-HubJunction([string]$Path) {
  if (-not $Path) { return $false }
  $i = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
  return [bool]($i -and ($i.Attributes -band [IO.FileAttributes]::ReparsePoint))
}

function Remove-HubJunction([string]$Path) {
  # Unlinks only; the target folder and its files stay.
  if (-not (Test-HubJunction $Path)) { throw "$Path is not a link; not removed." }
  [IO.Directory]::Delete($Path, $false)
}

function Get-HubJunctionTarget([string]$Path) {
  if (-not (Test-HubJunction $Path)) { return "" }
  $t = "$(@((Get-Item -LiteralPath $Path -Force).Target)[0])"
  if ($t.StartsWith('\??\')) { $t = $t.Substring(4) }
  return $t.TrimEnd('\')
}

function Set-HubJunction([string]$Link, [string]$Target) {
  if (-not (Test-Path -LiteralPath $Target -PathType Container)) { throw "Link target $Target not found." }
  if (Test-HubJunction $Link) { Remove-HubJunction $Link }
  elseif (Test-Path -LiteralPath $Link) { throw "$Link is a folder, not a link; not replaced." }
  New-Item -ItemType Junction -Path $Link -Target $Target | Out-Null
}

function Get-HubReleaseState([string]$InstallDir) {
  # Layout: Release (all parts link into one releases\ folder), Legacy (real folders), None, or Mixed.
  $parts = [ordered]@{}; $targets = @()
  foreach ($n in $Script:HubReleaseParts) {
    $p = Join-Path $InstallDir $n
    if (Test-HubJunction $p) { $parts[$n] = "link"; $targets += (Split-Path -Parent (Get-HubJunctionTarget $p)) }
    elseif (Test-Path -LiteralPath $p) { $parts[$n] = "folder" }
    else { $parts[$n] = "missing" }
  }
  $kinds = @($parts.Values)
  $uniq = @($targets | Sort-Object -Unique)
  $layout = "Mixed"; $current = ""
  if (-not ($kinds | Where-Object { $_ -ne "missing" })) { $layout = "None" }
  elseif (-not ($kinds | Where-Object { $_ -ne "link" }) -and $uniq.Count -eq 1) { $layout = "Release"; $current = $uniq[0] }
  elseif (-not ($kinds | Where-Object { $_ -eq "link" }) -and $parts["app"] -eq "folder") { $layout = "Legacy"; $current = $InstallDir.TrimEnd('\') }
  elseif (-not ($kinds | Where-Object { $_ -eq "folder" }) -and $uniq.Count -eq 1) { $current = $uniq[0] }
  return [pscustomobject]@{ Layout = $layout; Current = $current; Parts = $parts }
}

function Read-HubReleaseInfo([string]$Dir) {
  $i = [ordered]@{ Dir = $Dir.TrimEnd('\'); Name = (Split-Path -Leaf $Dir); Version = ""; Commit = ""; CreatedAt = ""; DbBackup = ""; SchemaStamp = ""; Complete = $false }
  $f = Join-Path $Dir "release.json"
  if (Test-Path -LiteralPath $f) {
    try { (Get-Content -LiteralPath $f -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { if ($i.Contains($_.Name) -and $_.Name -ne "Dir") { $i[$_.Name] = $_.Value } } } catch { }
  }
  $i.Complete = [bool](-not ($Script:HubReleaseParts | Where-Object { -not (Test-Path -LiteralPath (Join-Path $Dir $_)) }))
  return [pscustomobject]$i
}

function Write-HubReleaseInfo([string]$Dir, [hashtable]$Values) {
  $cur = Read-HubReleaseInfo $Dir
  $o = [ordered]@{}
  foreach ($k in @("Version", "Commit", "CreatedAt", "DbBackup", "SchemaStamp")) { $o[$k] = $(if ($Values.ContainsKey($k)) { $Values[$k] } else { $cur.$k }) }
  [IO.File]::WriteAllText((Join-Path $Dir "release.json"), ($o | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
}

function Get-HubReleases([string]$InstallDir) {
  # Newest first (folder names start with the timestamp).
  $r = Join-Path $InstallDir "releases"
  if (-not (Test-Path -LiteralPath $r)) { return @() }
  return @(Get-ChildItem -LiteralPath $r -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object { Read-HubReleaseInfo $_.FullName })
}

function Switch-HubRelease([string]$InstallDir, [string]$ReleaseDir) {
  # Points python, venv and app at $ReleaseDir. Only the links change; on any error they are put back as they were.
  foreach ($n in $Script:HubReleaseParts) { if (-not (Test-Path -LiteralPath (Join-Path $ReleaseDir $n))) { throw "Release $ReleaseDir has no $n folder; nothing was switched." } }
  $before = @{}
  foreach ($n in $Script:HubReleaseParts) {
    $l = Join-Path $InstallDir $n
    if (Test-HubJunction $l) { $before[$n] = Get-HubJunctionTarget $l }
    elseif (Test-Path -LiteralPath $l) { throw "$l is a folder, not a link; nothing was switched." }
  }
  $done = @()
  try {
    foreach ($n in $Script:HubReleaseParts) {
      # Track the part before changing it: Set-HubJunction removes the old link first, so even the part whose new link
      # creation fails must be restored by the catch block.
      $done += $n
      Set-HubJunction (Join-Path $InstallDir $n) (Join-Path $ReleaseDir $n)
    }
  }
  catch {
    $err = $_.Exception.Message
    $undo = @()
    foreach ($n in $done) {
      $l = Join-Path $InstallDir $n
      try { if ($before.ContainsKey($n)) { Set-HubJunction $l $before[$n] } elseif (Test-HubJunction $l) { Remove-HubJunction $l } }
      catch { $undo += "${n}: $($_.Exception.Message)" }
    }
    if ($undo.Count) { throw "Switch to $ReleaseDir failed: $err Restoring the previous links also failed: $($undo -join '; ')" }
    throw "Switch to $ReleaseDir failed and was undone: $err"
  }
}

function Move-HubLegacyToRelease([string]$InstallDir, [string]$ReleaseDir) {
  # First upgrade from the old layout: the real python, venv and app folders are renamed (same volume, nothing copied)
  # into $ReleaseDir and replaced by links. A folder still held stops the move, and what moved is put back.
  if (-not (Test-Path -LiteralPath $ReleaseDir)) { New-Item -ItemType Directory -Path $ReleaseDir -Force | Out-Null }
  $moved = @()
  try {
    foreach ($n in $Script:HubReleaseParts) {
      $src = Join-Path $InstallDir $n
      if ((Test-Path -LiteralPath $src) -and -not (Test-HubJunction $src)) { Move-Item -LiteralPath $src -Destination (Join-Path $ReleaseDir $n) -ErrorAction Stop; $moved += $n }
    }
    foreach ($n in $moved) { Set-HubJunction (Join-Path $InstallDir $n) (Join-Path $ReleaseDir $n) }
  }
  catch {
    $err = $_.Exception.Message
    $undo = @()
    foreach ($n in $moved) {
      try {
        $l = Join-Path $InstallDir $n
        if (Test-HubJunction $l) { Remove-HubJunction $l }
        if (-not (Test-Path -LiteralPath $l)) { Move-Item -LiteralPath (Join-Path $ReleaseDir $n) -Destination $l -ErrorAction Stop }
      }
      catch { $undo += "${n}: $($_.Exception.Message)" }
    }
    if ($undo.Count) { throw "Could not move the program folders into ${ReleaseDir}: $err Restoring the original folders also failed: $($undo -join '; ')" }
    throw "Could not move the program folders into ${ReleaseDir}: $err Nothing was replaced."
  }
  return $moved
}

function Get-HubFolderBytes([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return [long]0 }
  return [long](Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
}

function Test-HubUpgradePreflight([string]$InstallDir, [string]$DataDir, [string]$PackageDir, [bool]$ServiceExpected, [bool]$ServiceFound) {
  # Read-only checks before an upgrade changes anything. Problems stop the upgrade; Notes are printed.
  $problems = @(); $notes = @()
  if ($ServiceExpected -and -not $ServiceFound) { $problems += "service is not installed" }
  if (-not $DataDir -or -not (Test-Path -LiteralPath $DataDir)) { $problems += "data folder $DataDir not found" }
  else {
    $db = Get-HubDatabasePath $DataDir
    if (Test-Path -LiteralPath $db) {
      $need = (Get-Item -LiteralPath $db).Length + 200MB
      $free = (New-Object IO.DriveInfo([IO.Path]::GetPathRoot((Resolve-Path -LiteralPath $DataDir).Path))).AvailableFreeSpace
      if ($free -lt $need) { $problems += "data drive has $([math]::Round($free / 1MB)) MB free; the database backup needs $([math]::Round($need / 1MB)) MB" }
      $notes += "database $db ($([math]::Round((Get-Item -LiteralPath $db).Length / 1MB)) MB)"
    }
    else { $notes += "no database yet at $db" }
  }
  $rs = Get-HubReleaseState $InstallDir
  $notes += "program folder layout: $($rs.Layout)$(if ($rs.Current) { " ($($rs.Current))" }) [$(($rs.Parts.Keys | ForEach-Object { "$_=$($rs.Parts[$_])" }) -join ', ')]"
  if ($rs.Layout -eq "Mixed" -and ($rs.Parts.Values -contains "folder")) { $problems += "program folder $InstallDir has both links and folders for python / venv / app" }
  if ($rs.Layout -eq "Legacy" -and $rs.Parts["venv"] -eq "missing") { $notes += "no venv in the current version (an earlier upgrade did not finish); rollback to it is not possible" }
  if ($PackageDir -and (Test-Path -LiteralPath $PackageDir)) {
    $need = [long]((Get-HubFolderBytes (Join-Path $PackageDir "python")) + (Get-HubFolderBytes (Join-Path $PackageDir "app")) + (Get-HubFolderBytes (Join-Path $PackageDir "wheelhouse")) * 3) + 300MB
    $root = [IO.Path]::GetPathRoot($InstallDir)
    if (Test-Path -LiteralPath $root) {
      $free = (New-Object IO.DriveInfo($root)).AvailableFreeSpace
      if ($free -lt $need) { $problems += "program drive $root has $([math]::Round($free / 1MB)) MB free; the new version needs $([math]::Round($need / 1MB)) MB" }
    }
  }
  if (Test-Path -LiteralPath $InstallDir) {
    $probe = Join-Path $InstallDir ".preflight-$PID"
    try { [IO.File]::WriteAllText($probe, "x"); Remove-Item -LiteralPath $probe -Force } catch { $problems += "cannot write to ${InstallDir}: $($_.Exception.Message)" }
  }
  return [pscustomobject]@{ Ok = (-not $problems.Count); Problems = $problems; Notes = $notes; Layout = $rs }
}

function Get-HubDbSchemaStamp([string]$Python, [string]$Db) {
  # user_version + a hash of the schema SQL: tells whether a version changed the database layout.
  if (-not $Db -or -not (Test-Path -LiteralPath $Db)) { return "" }
  $code = "import sqlite3,sys,hashlib;c=sqlite3.connect(sys.argv[1]);v=c.execute('PRAGMA user_version').fetchone()[0];s=sorted((r[0] or '') for r in c.execute('select sql from sqlite_master'));c.close();print('%s:%s' % (v, hashlib.sha256(chr(10).join(s).encode()).hexdigest()[:16]))"
  $r = Invoke-HubCapture $Python @("-c", $code, $Db)
  if ($r.Code -ne 0) { return "" }
  return "$(@($r.Out)[-1])".Trim()
}

function Restore-HubDatabase([string]$Backup, [string]$Db, [string]$KeepDir) {
  # The database the failed version wrote is kept, never deleted. Stage the backup first; if any move fails, put every
  # file back so rollback never leaves the service with a half-moved or missing database.
  if (-not (Test-Path -LiteralPath $Backup)) { throw "Database backup $Backup not found." }
  if (-not (Test-Path -LiteralPath $KeepDir)) { New-Item -ItemType Directory -Path $KeepDir -Force | Out-Null }
  $kept = Join-Path $KeepDir ("{0}.after-upgrade-{1}" -f (Split-Path -Leaf $Db), (Get-Date -Format "yyyyMMdd-HHmmssfff"))
  $staged = "$Db.restore-$PID"
  $moved = @()
  try {
    Copy-Item -LiteralPath $Backup -Destination $staged -Force -ErrorAction Stop
    foreach ($x in @("", "-wal", "-shm")) {
      if (Test-Path -LiteralPath "$Db$x") { Move-Item -LiteralPath "$Db$x" -Destination "$kept$x" -ErrorAction Stop; $moved += $x }
    }
    Move-Item -LiteralPath $staged -Destination $Db -ErrorAction Stop
    return $kept
  }
  catch {
    $why = $_.Exception.Message
    if (Test-Path -LiteralPath $staged) { Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue }
    $undo = @()
    for ($i = $moved.Count - 1; $i -ge 0; $i--) {
      $x = $moved[$i]
      if ((Test-Path -LiteralPath "$kept$x") -and -not (Test-Path -LiteralPath "$Db$x")) {
        try { Move-Item -LiteralPath "$kept$x" -Destination "$Db$x" -ErrorAction Stop }
        catch { $undo += "$(if ($x) { $x } else { 'main' }): $($_.Exception.Message)" }
      }
      elseif (Test-Path -LiteralPath "$kept$x") { $undo += "$(if ($x) { $x } else { 'main' }): destination already exists" }
    }
    if ($undo.Count) { throw "Database restore from $Backup failed: $why Restoring the original database also failed: $($undo -join '; ')" }
    throw "Database restore from $Backup failed and the original files were put back: $why"
  }
}

function Get-HubLinkedPath([string]$InstallDir, [string]$Path) {
  # A path inside releases\<name>\ mapped to the same path through the program links (<InstallDir>\venv\...).
  $rel = (Join-Path $InstallDir "releases").TrimEnd('\') + '\'
  if (-not $Path -or -not $Path.StartsWith($rel, [StringComparison]::OrdinalIgnoreCase)) { return $Path }
  $rest = $Path.Substring($rel.Length); $i = $rest.IndexOf('\')
  if ($i -lt 0) { return $Path }
  return (Join-Path $InstallDir $rest.Substring($i + 1))
}

function Set-HubServiceImagePath([string]$ServiceName, [string]$ImagePath) {
  # Through SCM (Win32_Service.Change), not the registry: SCM does not reread ImagePath edited in the registry.
  $svc = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop
  $r = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{ PathName = $ImagePath }
  if ([int]$r.ReturnValue -ne 0) { throw "Could not set the program path of service $ServiceName (Win32_Service.Change returned $($r.ReturnValue))." }
}

# ------------------------------------------------------------------------------------------ console -> service
function Get-HubConsoleProcesses([int]$Port, [string]$ServiceName = "NovaHub") {
  # Nova Hub running in a console on the Hub port: a python process (python -m hhd serve / uvicorn) listening on
  # $Port that is not the service. Other python processes and other ports are never touched.
  $svcPid = 0
  $w = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
  if ($w) { $svcPid = [int]$w.ProcessId }
  $out = @()
  $pids = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique)
  foreach ($procId in $pids) {
    if (-not $procId -or $procId -eq $svcPid) { continue }
    $p = Get-CimInstance Win32_Process -Filter "ProcessId=$procId" -ErrorAction SilentlyContinue
    if (-not $p) { continue }
    $cl = "$($p.CommandLine)"
    if ($p.Name -notmatch '^pythonw?(\d+)?\.exe$') { continue }
    if ($cl -notmatch '(-m\s+hhd\b|uvicorn|hhd[\\/]__main__)') { continue }
    $out += [pscustomobject]@{ Id = [int]$procId; Name = $p.Name; CommandLine = $cl; Port = $Port }
  }
  return , $out
}

function Stop-HubConsoleProcesses($procs, [int]$Port, [int]$timeoutSeconds = 30) {
  foreach ($p in @($procs)) {
    if (-not $p) { continue }
    Write-Host "    Stopping Nova Hub console instance: $($p.Name) (process $($p.Id)) on port $Port"
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
  }
  $deadline = (Get-Date).AddSeconds($timeoutSeconds)
  while ((Get-Date) -lt $deadline) {
    if (-not (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)) { return $true }
    Start-Sleep -Milliseconds 500
  }
  return -not [bool](Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
}

function Test-HubServiceConfig([string]$ServiceName = "NovaHub", [string]$ExpectedAccount = "") {
  # Registered, Automatic (Delayed Start), restarts on failure, and runs as the selected virtual account or gMSA.
  if (-not $ExpectedAccount) { $ExpectedAccount = "NT SERVICE\$ServiceName" }
  $r = [ordered]@{ Ok = $false; Registered = $false; StartType = ""; Delayed = $false; Recovery = $false; Account = ""; State = ""; Problems = @() }
  $w = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
  if (-not $w) { $r.Problems = @("service $ServiceName is not registered"); return [pscustomobject]$r }
  $r.Registered = $true; $r.StartType = "$($w.StartMode)"; $r.Account = "$($w.StartName)"; $r.State = "$($w.State)"
  $k = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -ErrorAction SilentlyContinue
  $r.Delayed = [bool]($k -and $k.PSObject.Properties["DelayedAutostart"] -and [int]$k.DelayedAutostart -eq 1)
  $q = (& sc.exe qfailure $ServiceName 2>$null) -join "`n"
  $r.Recovery = $q -match 'RESTART'
  $p = @()
  if ($r.StartType -ne "Auto" -or -not $r.Delayed) { $p += "start type is $($r.StartType)$(if (-not $r.Delayed) { ' (not delayed)' }), expected Automatic (Delayed Start)" }
  if (-not $r.Recovery) { $p += "recovery does not restart the service on failure" }
  if ($r.Account -ine $ExpectedAccount) { $p += "runs as $($r.Account), expected $ExpectedAccount" }
  $r.Problems = $p
  $r.Ok = -not $p.Count
  return [pscustomobject]$r
}

function Find-HubHostingLine([string]$LogDir, [datetime]$Since) {
  # Newest "Hosting: service=" line logged since $Since, from any *.log in $LogDir; "" when none.
  # No file-level LastWriteTime filter: Windows does not refresh the directory entry (what Get-ChildItem
  # returns) of a log the running service keeps open, so an active log can look older than $Since.
  # Line timestamps decide instead.
  if (-not $LogDir -or -not (Test-Path -LiteralPath $LogDir)) { return "" }
  $best = ""; $bestT = [datetime]::MinValue
  foreach ($f in @(Get-ChildItem -LiteralPath $LogDir -Filter "*.log" -File -ErrorAction SilentlyContinue)) {
    $lines = @(Get-Content -LiteralPath $f.FullName -Tail 4000 -ErrorAction SilentlyContinue | Where-Object { "$_" -match 'Hosting: service=' })
    foreach ($l in $lines) {
      $t = [datetime]::MinValue
      if ("$l".Length -ge 19 -and [datetime]::TryParseExact("$l".Substring(0, 19), "yyyy-MM-dd HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture, 0, [ref]$t) -and
          $t -ge $Since.AddSeconds(-2) -and $t -ge $bestT) { $best = "$l".Trim(); $bestT = $t }
    }
  }
  return $best
}

function Test-HubServiceHosting([string]$ServiceName, [int]$Port, [string]$LogDir, [datetime]$Since, [int]$timeoutSeconds = 60) {
  # The service is Running, it owns the listener on $Port, and its log says "Hosting: service=True" since $Since.
  $r = [ordered]@{ Ok = $false; Running = $false; OwnsPort = $false; HostingLine = ""; Problems = @() }
  $deadline = (Get-Date).AddSeconds($timeoutSeconds)
  do {
    $w = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    $r.Running = [bool]($w -and $w.State -eq "Running")
    $owners = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique)
    $r.OwnsPort = [bool]($w -and $w.ProcessId -and ($owners -contains [int]$w.ProcessId))
    $r.HostingLine = Find-HubHostingLine $LogDir $Since
    if ($r.Running -and $r.OwnsPort -and $r.HostingLine -match 'Hosting: service=True') { $r.Ok = $true; break }
    Start-Sleep -Seconds 2
  } while ((Get-Date) -lt $deadline)
  $p = @()
  if (-not $r.Running) { $p += "service $ServiceName is not Running" }
  if (-not $r.OwnsPort) { $p += "port $Port is not served by the service process" }
  if ($r.HostingLine -notmatch 'Hosting: service=True') { $p += "the log has no 'Hosting: service=True' line$(if ($r.HostingLine) { " (last: $($r.HostingLine))" })" }
  $r.Problems = $p
  return [pscustomobject]$r
}

function Find-HubConsoleInstance([string]$ServiceName = "NovaHub") {
  # Any Nova Hub running in a console (python -m hhd serve) and the port it listens on; $null when none.
  $svcPid = 0
  $w = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
  if ($w) { $svcPid = [int]$w.ProcessId }
  foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name LIKE 'python%.exe'" -ErrorAction SilentlyContinue)) {
    if ([int]$p.ProcessId -eq $svcPid -or "$($p.CommandLine)" -notmatch '-m\s+hhd(\s+serve)?(\s|$)') { continue }
    $ports = @(Get-NetTCPConnection -OwningProcess $p.ProcessId -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty LocalPort -Unique)
    if ($ports.Count) { return [pscustomobject]@{ Id = [int]$p.ProcessId; Port = [int]$ports[0]; CommandLine = "$($p.CommandLine)" } }
  }
  return $null
}

function Resolve-HubSetupIcon([string]$PackageDir = "", [string]$ScriptRoot = "") {
  # hub.ico for the setup window title bar / taskbar (and the Setup.exe stamp from Set-SetupExeIcon.py).
  $roots = @()
  if ($PackageDir) { $roots += $PackageDir }
  if ($ScriptRoot) {
    $roots += $ScriptRoot
    $roots += (Split-Path -Parent $ScriptRoot)
    $roots += (Join-Path (Split-Path -Parent $ScriptRoot) "web\public")
    $roots += (Join-Path (Split-Path -Parent $ScriptRoot) "web\dist")
  }
  foreach ($r in $roots) {
    foreach ($rel in @("app\wwwroot\hub.ico", "deploy\hub.ico", "hub.ico", "wwwroot\hub.ico", "public\hub.ico")) {
      $p = Join-Path $r $rel
      if (Test-Path -LiteralPath $p) { return (Resolve-Path -LiteralPath $p).Path }
    }
  }
  return $null
}

function Start-HubWizardWithIcon([string]$WizardPath, [string]$PackageDir, [string]$IconPath = "") {
  # Launch the WPF wizard via a temporary .lnk so the taskbar uses hub.ico instead of powershell.exe.
  if (-not $IconPath) { $IconPath = Resolve-HubSetupIcon -PackageDir $PackageDir -ScriptRoot (Split-Path -Parent $WizardPath) }
  $ps = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
  $argv = "-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File `"$WizardPath`" -PackageDir `"$PackageDir`""
  if (-not $IconPath -or -not (Test-Path -LiteralPath $IconPath)) {
    $p = Start-Process -FilePath $ps -ArgumentList $argv -Wait -PassThru
    return [int]$p.ExitCode
  }
  $lnk = Join-Path $env:TEMP ("NovaHub-Setup-" + [Guid]::NewGuid().ToString("N").Substring(0, 8) + ".lnk")
  try {
    $sh = New-Object -ComObject WScript.Shell
    $sc = $sh.CreateShortcut($lnk)
    $sc.TargetPath = $ps
    $sc.Arguments = $argv
    $sc.WorkingDirectory = (Split-Path -Parent $WizardPath)
    $sc.Description = "Nova Hub Setup"
    $sc.IconLocation = "$IconPath,0"
    $sc.Save()
    $p = Start-Process -FilePath $lnk -Wait -PassThru
    return [int]$p.ExitCode
  }
  finally { Remove-Item -LiteralPath $lnk -Force -ErrorAction SilentlyContinue }
}
