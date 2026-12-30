[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$RockyIso,
  [Parameter(Mandatory = $true)][string]$HubPayload,
  [ValidateSet("ovf", "ova")][string]$OutputFormat = "ovf"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$ApprovedSources = Join-Path $PSScriptRoot "approved-sources.json"
$ApprovedSourcesLocal = Join-Path $PSScriptRoot "approved-sources.local.json"
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$DependencyLock = Join-Path $PSScriptRoot "requirements.lock"
$problems = New-Object System.Collections.Generic.List[string]

function Has-Command([string]$Name) {
  return $null -ne (Get-Command $Name -ErrorAction SilentlyContinue)
}

# Scanners write progress and results to stderr; under Stop, Windows PowerShell turns redirected stderr into a terminating error.
function Invoke-Scanner([string]$Name, [string[]]$Arguments) {
  $exe = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $exe) { return 1 }
  $ErrorActionPreference = "Continue"
  $global:LASTEXITCODE = -1
  & $exe.Source @Arguments 2>&1 | ForEach-Object { "$_" } | Write-Host
  $code = $LASTEXITCODE
  if ($code -isnot [int]) { return 1 }
  return $code
}

function Tool-Version([string]$Output) {
  if ($Output -match '(?m)\b([0-9]+\.[0-9]+\.[0-9]+)\b') { return $Matches[1] }
  return ""
}

if (-not (Test-Path -LiteralPath $ApprovedSources -PathType Leaf)) {
  throw "The reviewed appliance source manifest is missing. No image was built."
}
try {
  $approved = Get-Content -LiteralPath $ApprovedSources -Raw | ConvertFrom-Json
}
catch {
  throw "The reviewed appliance source manifest is invalid. No image was built."
}
# Optional gitignored allowlist for lab vCenter hosts (never commit real names).
if (Test-Path -LiteralPath $ApprovedSourcesLocal -PathType Leaf) {
  try {
    $localApproved = Get-Content -LiteralPath $ApprovedSourcesLocal -Raw | ConvertFrom-Json
    $merged = @(
      @($approved.approvedVsphereServers | ForEach-Object { "$_" }) +
      @($localApproved.approvedVsphereServers | ForEach-Object { "$_" })
    ) | Where-Object { $_ -and $_.Trim() } | Select-Object -Unique
    $approved.approvedVsphereServers = @($merged)
    $proposed = @(
      @($approved.proposedVsphereServers | ForEach-Object { "$_" }) +
      @($localApproved.proposedVsphereServers | ForEach-Object { "$_" })
    ) | Where-Object { $_ -and $_.Trim() } | Select-Object -Unique
    $approved.proposedVsphereServers = @($proposed)
  }
  catch {
    throw "The local appliance source override is invalid. No image was built."
  }
}

if (-not (Has-Command "packer")) {
  $problems.Add("Packer is not available.")
}
else {
  $packerLine = (& packer version 2>$null | Select-Object -First 1)
  $packerVersion = if ("$packerLine" -match 'v([0-9]+\.[0-9]+\.[0-9]+)') { $Matches[1] } else { "" }
  if (-not $approved.tooling.packerVersion -or $packerVersion -cne "$($approved.tooling.packerVersion)") {
    $problems.Add("Packer does not match the reviewed version.")
  }
  $plugins = (& packer plugins installed 2>$null) -join "`n"
  $pluginVersion = [regex]::Escape("$($approved.tooling.vspherePluginVersion)")
  if ($LASTEXITCODE -or -not $pluginVersion -or $plugins -notmatch "packer-plugin-vsphere_v$pluginVersion") {
    $problems.Add("The approved Packer vSphere plugin is not available.")
  }
}

if (-not (Has-Command "xorriso") -and -not (Has-Command "mkisofs") -and -not (Has-Command "oscdimg")) {
  $problems.Add("Packer needs xorriso, mkisofs or oscdimg on PATH to build the OEMDRV disc.")
}

foreach ($discFile in @("kickstart\ks.cfg", "systemd\nova-hub.service", "systemd\nova-hub-firstboot.service", "systemd\nova-hub-accounts.service", "systemd\nova-hub-tls.service", "systemd\nova-hub-tls.path", "systemd\nova-hub-keys.service", "systemd\nova-hub-tls-init.service", "systemd\nova-hub-console.service", "firewalld\nova-hub.xml", "selinux\nova_hub.te", "selinux\nova_hub.fc")) {
  $discPath = Join-Path $PSScriptRoot $discFile
  if (-not (Test-Path -LiteralPath $discPath -PathType Leaf) -or ([IO.File]::ReadAllBytes($discPath) -contains 13)) {
    $problems.Add("$discFile is missing or has Windows line endings.")
  }
}

if (-not (Test-Path -LiteralPath $HubPayload -PathType Leaf) -or (Split-Path -Leaf $HubPayload) -cne "nova-hub-payload.tar.gz") {
  $problems.Add("The Hub payload nova-hub-payload.tar.gz does not exist at the supplied path.")
}
elseif (Test-Path -LiteralPath $DependencyLock -PathType Leaf) {
  $lockDir = Join-Path ([IO.Path]::GetTempPath()) ("hhd-lock-" + [guid]::NewGuid().ToString("N"))
  New-Item -ItemType Directory -Path $lockDir | Out-Null
  try {
    & tar.exe -xzf $HubPayload -C $lockDir requirements.lock 2>$null
    $inner = Join-Path $lockDir "requirements.lock"
    if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $inner -PathType Leaf) -or
        (Get-FileHash -Algorithm SHA256 -LiteralPath $inner).Hash -cne (Get-FileHash -Algorithm SHA256 -LiteralPath $DependencyLock).Hash) {
      $problems.Add("The payload requirements.lock does not match the scanned deploy/appliance/requirements.lock.")
    }
  }
  finally {
    Remove-Item -LiteralPath $lockDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}

if ((Test-Path -LiteralPath $DependencyLock -PathType Leaf) -and
    (Get-Content -LiteralPath $DependencyLock -Raw) -notmatch '--hash=sha256:[0-9a-f]{64}') {
  $problems.Add("The dependency lock has no SHA-256 hashes; the appliance installs with --require-hashes.")
}

if (-not (Test-Path -LiteralPath $DependencyLock -PathType Leaf)) {
  $problems.Add("The pinned dependency lock is missing.")
}
elseif ("$($approved.tooling.scannerName)" -eq "pip-audit" -and (Has-Command "pip-audit")) {
  $scannerVersion = Tool-Version "$(& pip-audit --version 2>$null)"
  if (-not $approved.tooling.scannerVersion -or $scannerVersion -cne "$($approved.tooling.scannerVersion)") {
    $problems.Add("pip-audit does not match the reviewed version.")
  }
  else {
    if ((Invoke-Scanner "pip-audit" @("-r", $DependencyLock, "--disable-pip", "--require-hashes")) -ne 0) { $problems.Add("pip-audit rejected the appliance dependency lock.") }
  }
}
elseif ("$($approved.tooling.scannerName)" -eq "osv-scanner" -and (Has-Command "osv-scanner")) {
  $scannerVersion = Tool-Version "$(& osv-scanner --version 2>$null)"
  if (-not $approved.tooling.scannerVersion -or $scannerVersion -cne "$($approved.tooling.scannerVersion)") {
    $problems.Add("osv-scanner does not match the reviewed version.")
  }
  else {
    if ((Invoke-Scanner "osv-scanner" @("scan", "source", "-L", $DependencyLock)) -ne 0) { $problems.Add("osv-scanner rejected the appliance dependency lock.") }
  }
}
else {
  $problems.Add("The reviewed dependency scanner is not available; dependency changes are blocked.")
}

if (-not (Test-Path -LiteralPath $RockyIso -PathType Leaf)) {
  $problems.Add("The approved Rocky Linux ISO does not exist at the supplied path.")
}
else {
  $approvedHash = "$($approved.rockyLinux10.isoSha256)"
  $approvedName = "$($approved.rockyLinux10.isoFilename)"
  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $RockyIso).Hash
  if ($approvedHash -notmatch '^[0-9A-Fa-f]{64}$' -or
      $actual -cne $approvedHash.ToUpperInvariant() -or
      (Split-Path -Leaf $RockyIso) -cne $approvedName) {
    $problems.Add("The Rocky Linux ISO SHA-256 does not match the approved value.")
  }
}

if ($OutputFormat -eq "ova") {
  if (-not (Has-Command "ovftool") -or -not "$($approved.tooling.ovftoolVersion)") {
    $problems.Add("OVA output requires the reviewed VMware ovftool version on PATH.")
  }
}

$requiredReferences = @(
  "HHD_PACKER_VSPHERE_SERVER",
  "HHD_PACKER_VSPHERE_USERNAME",
  "HHD_PACKER_VSPHERE_PASSWORD_FILE",
  "HHD_PACKER_VSPHERE_DATACENTER",
  "HHD_PACKER_VSPHERE_DATASTORE",
  "HHD_PACKER_VSPHERE_CLUSTER",
  "HHD_PACKER_VSPHERE_NETWORK"
)
foreach ($name in $requiredReferences) {
  if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($name))) {
    $problems.Add("Missing build reference: $name")
  }
}
$server = [Environment]::GetEnvironmentVariable("HHD_PACKER_VSPHERE_SERVER")
$approvedServers = @($approved.approvedVsphereServers | ForEach-Object { "$_".Trim().ToLowerInvariant() })
if ($server -and $approvedServers -notcontains $server.Trim().ToLowerInvariant()) {
  $problems.Add("The vSphere server is not in the reviewed build allowlist.")
}
$passwordFile = [Environment]::GetEnvironmentVariable("HHD_PACKER_VSPHERE_PASSWORD_FILE")
if ($passwordFile -and -not (Test-Path -LiteralPath $passwordFile -PathType Leaf)) {
  $problems.Add("The saved vSphere credential reference does not exist.")
}

if ($problems.Count) {
  $problems | ForEach-Object { Write-Error $_ -ErrorAction Continue }
  throw "Nova Hub appliance prerequisites failed ($($problems.Count)). No image was built."
}

Write-Host "Nova Hub Rocky Linux appliance prerequisites passed." -ForegroundColor Green
