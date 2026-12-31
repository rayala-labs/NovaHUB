<#
.SYNOPSIS
  Changes Nova Hub's TLS certificate after deployment (for example to a domain CA certificate). Windows PowerShell 5.1.

.DESCRIPTION
  Same steps as Settings > Certificate in the app:
    1. Checks the certificate: FQDN/host name in the SAN, validity, RSA private key, Server Authentication, chain trust
       (an untrusted chain is a warning only).
    2. Moves the current <DataDir>\tls\hub-cert.pem / hub-key.pem to <DataDir>\tls\previous, writes the new pair (the key
       file: SYSTEM and Administrators Full, the service account Read, no inherited access) and updates the service
       Environment and install.json if the paths change.
    3. Restarts the service and waits up to -HealthTimeoutSeconds (60) for HTTP 200 from /api/health over HTTPS, accepting
       only the new certificate. With no healthy answer it puts the previous certificate back and restarts again.
    4. Writes <DataDir>\tls\requests\status.json; the app audits the outcome (no secrets).
  The PFX password is read from stdin (piped) or a masked prompt. It is never written to a file, the log or the console.

  -FromRequest is used by the "<ServiceName> Certificate" scheduled task (SYSTEM) that the app starts: it applies
  <DataDir>\tls\requests\request.json (and, for a PFX, the PEM pair the app staged next to it).

.EXAMPLE
  .\Set-NovaHubCertificate.ps1 -Thumbprint 0123456789ABCDEF0123456789ABCDEF01234567
.EXAMPLE
  .\Set-NovaHubCertificate.ps1 -PfxPath D:\certs\hub.pfx          # prompts for the password (masked)
.EXAMPLE
  .\Set-NovaHubCertificate.ps1 -Thumbprint 0123... -WhatIf        # checks only, changes nothing
#>
[CmdletBinding(DefaultParameterSetName = "Store", SupportsShouldProcess = $true)]
param(
  [Parameter(ParameterSetName = "Store", Mandatory = $true)][string]$Thumbprint,
  [Parameter(ParameterSetName = "Pfx", Mandatory = $true)][string]$PfxPath,
  [Parameter(ParameterSetName = "Request", Mandatory = $true)][switch]$FromRequest,
  [string]$InstallDir = (Join-Path $env:ProgramFiles "Nova Hub"),
  [string]$DataDir = "",
  [string]$ServiceName = "NovaHub",
  [int]$Port = 0,
  [string]$StorePath = "Cert:\LocalMachine\My",
  [string]$ServiceAccount = "",
  [ValidateRange(5, 600)][int]$HealthTimeoutSeconds = 60,
  [string]$HealthUrl = "",
  # Tests / no Windows service: skip the elevation check and the registry; -RestartScript restarts the listener instead.
  [switch]$NoService,
  [scriptblock]$RestartScript = $null,
  [string]$HostName = "",
  [string]$Fqdn = ""
)
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "NovaHub.Setup.ps1")
. (Join-Path $PSScriptRoot "NovaHub.Tls.ps1")

function Write-Note([string]$m) { Write-Host "    $m" }
function Write-Step([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }

# --- settings of the install ------------------------------------------------------------------------------------------
$state = @{}
$stateFile = Join-Path $InstallDir "install.json"
if (Test-Path -LiteralPath $stateFile) {
  try { (Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $state[$_.Name] = $_.Value } } catch { Write-Warning "Could not read ${stateFile}: $($_.Exception.Message)" }
}
$svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
$svcEnv = @()
if (-not $NoService) {
  $v = Get-ItemProperty -Path $svcKey -Name Environment -ErrorAction SilentlyContinue
  if ($v) { $svcEnv = @($v.Environment) }
}
function Get-EnvValue([string[]]$envList, [string]$name) {
  foreach ($l in $envList) { $kv = "$l".Split([char]'=', 2); if ($kv.Count -eq 2 -and $kv[0] -ieq $name) { return $kv[1] } }
  return ""
}
if (-not $DataDir) { $DataDir = if ($state["DataDir"]) { "$($state.DataDir)" } elseif (Get-EnvValue $svcEnv "HHD_CONFIG") { Split-Path -Parent (Get-EnvValue $svcEnv "HHD_CONFIG") } else { Join-Path $env:ProgramData "NovaHub" } }
if (-not $Port) { $Port = if ($state["Port"]) { [int]$state.Port } elseif (Get-EnvValue $svcEnv "HHD_PORT") { [int](Get-EnvValue $svcEnv "HHD_PORT") } else { 8443 } }
$curCert = if ($NoService -or -not $svcEnv) { "$($state['TlsCertPem'])" } else { Get-EnvValue $svcEnv "HHD_TLS_CERT" }
$curKey = if ($NoService -or -not $svcEnv) { "$($state['TlsKeyPem'])" } else { Get-EnvValue $svcEnv "HHD_TLS_KEY" }
$logDir = if ($state["LogDir"]) { "$($state.LogDir)" } else { Join-Path $DataDir "logs" }
if (-not $ServiceAccount -and -not $NoService) {
  $o = (Get-ItemProperty -Path $svcKey -Name ObjectName -ErrorAction SilentlyContinue)
  $ServiceAccount = if ($o -and $o.ObjectName -and $o.ObjectName -ne "LocalSystem") { "$($o.ObjectName)" } else { "NT SERVICE\$ServiceName" }
}
$tlsDir = Join-Path $DataDir "tls"
$reqDir = Join-Path $tlsDir "requests"
$prevDir = Join-Path $tlsDir "previous"
$newCert = Join-Path $tlsDir "hub-cert.pem"
$newKey = Join-Path $tlsDir "hub-key.pem"
$names = Get-HubHostNames
if (-not $HostName) { $HostName = $names.Host }
if (-not $Fqdn) { $Fqdn = $names.Fqdn }
if (-not $HealthUrl) { $HealthUrl = "https://127.0.0.1:$Port/api/health" }

# --- status.json (read by the app; written fresh each time, never through a link) --------------------------------------
$status = [ordered]@{ id = ""; state = "applying"; source = ""; thumbprint = ""; previousThumbprint = ""; subject = ""
  requestedBy = "console ($([Security.Principal.WindowsIdentity]::GetCurrent().Name))"; requestedAt = (Get-Date).ToUniversalTime().ToString("o")
  updatedAt = ""; message = "" }
function Assert-PlainPath([string]$p) {
  if ((Test-Path -LiteralPath $p) -and ((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Refusing to use $p (it is a link)." }
}
function Write-Status([string]$state, [string]$message = "") {
  $status.state = $state; $status.message = $message; $status.updatedAt = (Get-Date).ToUniversalTime().ToString("o")
  if (-not (Test-Path -LiteralPath $reqDir) -or $WhatIfPreference) { return }
  try {
    Assert-PlainPath $reqDir
    $f = Join-Path $reqDir "status.json"
    if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
    [IO.File]::WriteAllText($f, ($status | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
  }
  catch { Write-Warning "Could not write status.json: $($_.Exception.Message)" }
}

$transcript = $false
if (-not $WhatIfPreference) {
  try {
    if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
    Remove-HubOldFiles $logDir "cert-change-*.log" 4
    Start-Transcript -LiteralPath (Join-Path $logDir ("cert-change-{0}.log" -f (Get-Date -Format "yyyyMMdd-HHmmss"))) | Out-Null
    $transcript = $true
  }
  catch { Write-Warning "No log file: $($_.Exception.Message)" }
}

$Script:exit = 0
function Invoke-CertChange {
$cert = $null; $extra = $null; $stagedKey = ""; $stagedCert = ""
try {
  Write-Step "Nova Hub certificate ($ServiceName, $DataDir, port $Port)"
  if (-not $NoService -and -not $WhatIfPreference) {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run from an elevated PowerShell (Run as administrator). -WhatIf only checks." }
  }

  # --- 1. the certificate -----------------------------------------------------------------------------------------------
  switch ($PSCmdlet.ParameterSetName) {
    "Store" {
      $status.source = "store"
      $cert = Get-HubCertificate $Thumbprint $StorePath
      $info = Get-HubCertInfo $cert -Chain
    }
    "Pfx" {
      $status.source = "pfx"
      if (-not (Test-Path -LiteralPath $PfxPath)) { throw "No file at $PfxPath." }
      $pw = $null
      if ([Console]::IsInputRedirected) { $pw = [Console]::In.ReadLine(); if ($null -eq $pw) { $pw = "" } }
      else { $pw = Read-Host "PFX password" -AsSecureString }
      try { $p = Import-HubPfx ([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $PfxPath).Path)) $pw } finally { $pw = $null }
      $cert = $p.Leaf; $extra = $p.Extra
      $info = Get-HubCertInfo $cert -Extra $extra -Chain -KeyCheck
    }
    "Request" {
      Assert-PlainPath $reqDir
      $rf = Join-Path $reqDir "request.json"
      Assert-PlainPath $rf
      if (-not (Test-Path -LiteralPath $rf)) { throw "No request at $rf." }
      $r = Get-Content -LiteralPath $rf -Raw | ConvertFrom-Json
      # Written by the (less privileged) service: only these fields are used, and only as data.
      $src = "$($r.source)"; $tp = ("$($r.thumbprint)" -replace "[^0-9A-Fa-f]", "").ToUpperInvariant()
      if ($src -notin @("store", "pfx") -or $tp.Length -ne 40) { throw "Invalid request." }
      $status.id = ("$($r.id)" -replace "[^0-9A-Za-z-]", ""); $status.source = $src
      $status.requestedBy = ("$($r.requestedBy)" -replace "[\r\n]", "")
      if ($r.PSObject.Properties["requestedAt"] -and $r.requestedAt) { $status.requestedAt = "$($r.requestedAt)" }
      Write-Status "applying"
      if ($src -eq "store") {
        $cert = Get-HubCertificate $tp $StorePath
        $info = Get-HubCertInfo $cert -Chain
      }
      else {
        $stagedCert = Join-Path $reqDir "hub-cert.pem"; $stagedKey = Join-Path $reqDir "hub-key.pem"
        foreach ($f in @($stagedCert, $stagedKey)) { Assert-PlainPath $f; if (-not (Test-Path -LiteralPath $f)) { throw "The staged certificate is missing." } }
        $txt = [IO.File]::ReadAllText($stagedCert)
        $m = [regex]::Matches($txt, '-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----', 'Singleline')
        if ($m.Count -lt 1) { throw "The staged certificate can't be read." }
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String(($m[0].Groups[1].Value -replace '\s', '')))
        if ($cert.Thumbprint -ne $tp) { throw "The staged certificate is not the one that was requested." }
        $extra = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
        for ($i = 1; $i -lt $m.Count; $i++) { [void]$extra.Add((New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String(($m[$i].Groups[1].Value -replace '\s', ''))))) }
        $info = Get-HubCertInfo $cert -Extra $extra -Chain
        $k = [IO.File]::ReadAllText($stagedKey)
        $info.hasPrivateKey = $k.Contains("-----BEGIN RSA PRIVATE KEY-----"); $k = $null
      }
    }
  }
  $status.thumbprint = $info.thumbprint; $status.subject = $info.subject
  Write-Note "Subject     : $($info.subject)"
  Write-Note "Issuer      : $($info.issuer)$(if ($info.selfSigned) { ' (self-signed)' })"
  Write-Note "SAN         : $(@($info.sans) -join ', ')"
  Write-Note "Thumbprint  : $($info.thumbprint)"
  $checks = Get-HubCertChecks $info $HostName $Fqdn
  foreach ($c in $checks) {
    $col = @{ ok = "Green"; warn = "Yellow"; error = "Red" }[$c.Level]
    Write-Host ("    {0,-5} {1,-22} {2}" -f $c.Level.ToUpper(), $c.Label, $c.Detail) -ForegroundColor $col
  }
  $bad = @($checks | Where-Object { $_.Level -eq "error" })
  if ($bad.Count) {
    $Script:exit = 2
    Write-Status "failed" ("Checks failed: " + (($bad | ForEach-Object { "$($_.Label) $($_.Detail)" }) -join "; "))
    Write-Host "Not changed: the certificate didn't pass the checks." -ForegroundColor Red
    return
  }
  if (-not $PSCmdlet.ShouldProcess($tlsDir, "use certificate $($info.thumbprint) and restart $ServiceName")) { Write-Host "Checks passed (-WhatIf: nothing changed)."; return }

  # --- 2. swap the PEM pair (previous pair kept in tls\previous with its ACL) ------------------------------------------------
  $prevTp = if ($curCert -and (Test-Path -LiteralPath $curCert)) { Get-HubPemThumbprint $curCert } else { "" }
  $status.previousThumbprint = $prevTp
  if (-not (Test-Path -LiteralPath $tlsDir)) { New-Item -ItemType Directory -Path $tlsDir -Force | Out-Null }
  if (Test-Path -LiteralPath $prevDir) { Remove-Item -LiteralPath $prevDir -Recurse -Force }
  New-Item -ItemType Directory -Path $prevDir -Force | Out-Null
  [void](Invoke-HubNative "icacls.exe" @($prevDir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "$([Security.Principal.WindowsIdentity]::GetCurrent().Name):(OI)(CI)F", "/Q") "icacls previous")
  $moved = @()
  foreach ($f in @($newCert, $newKey)) {
    if (Test-Path -LiteralPath $f) { $to = Join-Path $prevDir (Split-Path -Leaf $f); Move-Item -LiteralPath $f -Destination $to -Force; $moved += , @($f, $to) }
  }
  $oldEnv = $svcEnv
  $oldState = if (Test-Path -LiteralPath $stateFile) { [IO.File]::ReadAllText($stateFile) } else { $null }

  function Restore-Previous {
    foreach ($f in @($newCert, $newKey)) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }
    foreach ($m in $moved) { Move-Item -LiteralPath $m[1] -Destination $m[0] -Force }
    if (-not $NoService -and $oldEnv) { New-ItemProperty -Path $svcKey -Name Environment -PropertyType MultiString -Value $oldEnv -Force | Out-Null }
    if ($null -ne $oldState) { [IO.File]::WriteAllText($stateFile, $oldState, (New-Object Text.UTF8Encoding($false))) }
  }
  function Restart-Hub {
    if ($RestartScript) { & $RestartScript; return }
    if ($NoService) { return }
    $s = Get-Service -Name $ServiceName
    if ($s.Status -ne "Stopped") { Stop-Service -Name $ServiceName; $s.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(60)) }
    Start-Service -Name $ServiceName
  }

  try {
    if ($PSCmdlet.ParameterSetName -eq "Request" -and $stagedKey) {
      [IO.File]::WriteAllText($newCert, [IO.File]::ReadAllText($stagedCert), (New-Object Text.UTF8Encoding($false)))
      New-HubPrivateFile $newKey
      $k = [IO.File]::ReadAllText($stagedKey)
      try { [IO.File]::WriteAllText($newKey, $k, (New-Object Text.UTF8Encoding($false))) } finally { $k = $null }
    }
    else { [void](Export-HubTlsPem $cert $tlsDir $extra) }
    if ($ServiceAccount) { [void](Invoke-HubNative "icacls.exe" @($newKey, "/grant", "${ServiceAccount}:R", "/Q") "icacls grant $ServiceAccount Read") }
    Write-Note "Wrote $newCert and $newKey (key: SYSTEM, Administrators$(if ($ServiceAccount) { ", $ServiceAccount Read" }))"
    if (-not $NoService -and $svcEnv -and ((Get-EnvValue $svcEnv "HHD_TLS_CERT") -ne $newCert -or (Get-EnvValue $svcEnv "HHD_TLS_KEY") -ne $newKey)) {
      $ne = @($svcEnv | Where-Object { "$_" -notmatch '^HHD_TLS_(CERT|KEY)=' }) + @("HHD_TLS_CERT=$newCert", "HHD_TLS_KEY=$newKey")
      New-ItemProperty -Path $svcKey -Name Environment -PropertyType MultiString -Value $ne -Force | Out-Null
      Write-Note "Service Environment: HHD_TLS_CERT/HHD_TLS_KEY -> $tlsDir"
    }
    if ($null -ne $oldState) {
      $st = $oldState | ConvertFrom-Json
      foreach ($kv in @(@("TlsCertPem", $newCert), @("TlsKeyPem", $newKey), @("TlsThumbprint", $info.thumbprint), @("TlsSource", $status.source))) {
        if ($st.PSObject.Properties[$kv[0]]) { $st.($kv[0]) = $kv[1] } else { $st | Add-Member -NotePropertyName $kv[0] -NotePropertyValue $kv[1] }
      }
      [IO.File]::WriteAllText($stateFile, ($st | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
    }
  }
  catch { Restore-Previous; throw }

  # --- 3. restart, health, roll back ------------------------------------------------------------------------------------------
  Write-Step "Restarting $ServiceName"
  Write-Status "restarting"
  $h = $null
  try { Restart-Hub; $h = Test-HubHealth $HealthUrl $info.thumbprint $HealthTimeoutSeconds }
  catch { $h = [pscustomobject]@{ Ok = $false; LastError = (Get-HubExceptionChain $_) } }
  if ($h.Ok) {
    Write-Host "Done: $HealthUrl answers with $($info.thumbprint)." -ForegroundColor Green
    Write-Status "applied"
    return
  }
  $why = "No healthy answer from $HealthUrl within $HealthTimeoutSeconds s ($($h.LastError))."
  Write-Warning "$why Restoring the previous certificate."
  Restore-Previous
  $back = $null
  try { Restart-Hub; $back = if ($prevTp) { Test-HubHealth $HealthUrl $prevTp $HealthTimeoutSeconds } else { $null } }
  catch { $back = [pscustomobject]@{ Ok = $false; LastError = (Get-HubExceptionChain $_) } }
  if ($back -and -not $back.Ok) { $Script:exit = 4; Write-Status "failed" "$why Previous certificate restored, but the service is not healthy: $($back.LastError)"; Write-Host "Previous certificate restored; the service is NOT healthy. Check $logDir." -ForegroundColor Red }
  else { $Script:exit = 3; Write-Status "rolledBack" "$why Previous certificate restored."; Write-Host "Rolled back to the previous certificate$(if ($prevTp) { " ($prevTp)" })." -ForegroundColor Yellow }
}
catch {
  if (-not $Script:exit) { $Script:exit = 2 }
  $msg = ($_.Exception.Message -replace '\s+', ' ').Trim()
  Write-Status "failed" $msg
  Write-Host "Not changed: $msg" -ForegroundColor Red
}
finally {
  if ($PSCmdlet.ParameterSetName -eq "Request") {
    foreach ($f in @("request.json", "hub-cert.pem", "hub-key.pem")) { $p = Join-Path $reqDir $f; try { if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force } } catch { } }
  }
  if ($cert -and $PSCmdlet.ParameterSetName -eq "Pfx") { $cert.Reset() }
}
}
Invoke-CertChange
if ($transcript) { try { Stop-Transcript | Out-Null } catch { } }
exit $Script:exit
