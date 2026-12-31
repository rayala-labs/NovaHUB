<#
.SYNOPSIS
  Apply a Nova Hub installer from About › Updates (SYSTEM scheduled task).

.DESCRIPTION
  -FromRequest reads <DataDir>\updates\requests\request.json written by the Hub, runs the Setup exe /Q,
  writes status.json, and leaves the service to come back on the new build.

  Also usable elevated by hand:
    powershell -File Apply-NovaHubUpdate.ps1 -SetupExe D:\Installers\NovaHub-Setup-1.0.5.exe
#>
[CmdletBinding(DefaultParameterSetName = "FromRequest")]
param(
  [Parameter(ParameterSetName = "FromRequest")][switch]$FromRequest,
  [Parameter(ParameterSetName = "Direct", Mandatory = $true)][string]$SetupExe,
  [string]$InstallDir = (Join-Path $env:ProgramFiles "Nova Hub"),
  [string]$DataDir = "",
  [string]$ServiceName = "NovaHub",
  [string]$PackageDir = "",
  [string]$PublisherThumbprint = "",
  [switch]$VerifyOnly
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

function Write-Status([string]$dir, [hashtable]$h) {
  $h.updatedAt = [DateTime]::UtcNow.ToString("o")
  $p = Join-Path $dir "status.json"
  ($h | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath $p -Encoding UTF8
}

function Assert-TrustedFile([string]$path, [string]$root) {
  $full = [IO.Path]::GetFullPath($path)
  if (-not $full.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) { throw "Trusted update file is outside the package directory." }
  if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw "Trusted update file is missing: $(Split-Path -Leaf $full)" }
  $current = Get-Item -LiteralPath $full -Force
  while ($null -ne $current -and $current.FullName.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {
    if (($current.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Trusted update path contains a reparse point." }
    $current = if ($current -is [IO.FileInfo]) { $current.Directory } else { $current.Parent }
  }
  return $full
}

function Get-TrustedInstaller([string]$root, [string]$version, [string]$requestHash) {
  if ($version -notmatch '^\d+\.\d+\.\d+$') { throw "Update request version is invalid." }
  if (-not (Test-Path -LiteralPath $root -PathType Container)) { throw "Trusted package directory not found: $root" }
  $root = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $root).Path).TrimEnd('\')
  $name = "NovaHub-Setup-$version.exe"
  $setup = Assert-TrustedFile (Join-Path $root $name) $root
  $releasePath = Assert-TrustedFile (Join-Path $root "NovaHub-Release-$version.json") $root
  $sidecarPath = Assert-TrustedFile "$setup.sha256" $root
  $release = Get-Content -LiteralPath $releasePath -Raw -Encoding UTF8 | ConvertFrom-Json
  if ("$($release.product)" -cne "Nova Hub" -or "$($release.version)" -cne $version) {
    throw "Release metadata does not identify Nova Hub $version."
  }
  $matches = @($release.artifacts | Where-Object { "$($_.fileName)" -ceq $name })
  if ($matches.Count -ne 1) { throw "Release metadata does not contain exactly one entry for $name." }
  $expected = "$($matches[0].sha256)".ToUpperInvariant()
  $size = [long]$matches[0].sizeBytes
  $sidecar = @((Get-Content -LiteralPath $sidecarPath -Raw -Encoding ASCII) -split '\s+' | Where-Object { $_ })
  if ($expected -notmatch '^[0-9A-F]{64}$' -or $sidecar.Count -lt 1 -or $sidecar[0].ToUpperInvariant() -cne $expected) {
    throw "Release metadata and SHA-256 sidecar do not agree for $name."
  }
  if ($sidecar.Count -gt 1 -and (Split-Path -Leaf $sidecar[-1].TrimStart('*')) -cne $name) {
    throw "SHA-256 sidecar names a different installer."
  }
  if ($size -le 0 -or (Get-Item -LiteralPath $setup).Length -ne $size) { throw "Release metadata size does not match $name." }
  if ($requestHash -notmatch '^[0-9A-Fa-f]{64}$' -or $requestHash.ToUpperInvariant() -cne $expected) {
    throw "Update request hash does not match trusted release metadata."
  }
  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $setup).Hash.ToUpperInvariant()
  if ($actual -cne $expected) { throw "SHA-256 mismatch for $name." }
  return $setup
}

function Assert-PublisherSignature([string]$path, [string]$thumbprint) {
  $pin = "$thumbprint".Replace(" ", "").ToUpperInvariant()
  if ($pin -notmatch '^[0-9A-F]{40}$') {
    throw "Automated updates require the pinned 40-character Authenticode publisher certificate thumbprint."
  }
  $sig = Get-AuthenticodeSignature -LiteralPath $path
  if ($sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or -not $sig.SignerCertificate) {
    throw "The Nova Hub installer does not have a valid Authenticode signature."
  }
  if ("$($sig.SignerCertificate.Thumbprint)".Replace(" ", "").ToUpperInvariant() -cne $pin) {
    throw "The Nova Hub installer is not signed by the pinned corporate publisher certificate."
  }
}

function Copy-ToSystemStaging([string]$source, [string]$expectedHash, [string]$publisherThumbprint) {
  # Never execute from the package share. Re-verify a private copy so a share
  # writer cannot replace the installer between validation and execution.
  # A new folder under Program Files: a standard user can't create it first and keep rights on it, as under ProgramData.
  $root = Join-Path $env:ProgramFiles ("NovaHub-update-" + [Guid]::NewGuid().ToString("N"))
  New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
  & icacls.exe $root /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" /Q | Out-Null
  if ($LASTEXITCODE) { throw "Could not secure the SYSTEM update staging directory." }
  $target = Join-Path $root (Split-Path -Leaf $source)
  Copy-Item -LiteralPath $source -Destination $target -ErrorAction Stop
  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash.ToUpperInvariant()
  if ($actual -cne $expectedHash.ToUpperInvariant()) {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    throw "The staged installer hash changed during the trusted copy."
  }
  try { Assert-PublisherSignature $target $publisherThumbprint }
  catch { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue; throw }
  return $target
}

if (-not $DataDir) {
  $sf = Join-Path $InstallDir "install.json"
  if (Test-Path -LiteralPath $sf) {
    $j = Get-Content -LiteralPath $sf -Raw | ConvertFrom-Json
    if ($j.PSObject.Properties["DataDir"]) { $DataDir = [string]$j.DataDir }
  }
}
if (-not $DataDir) { throw "DataDir is required (or install.json must have DataDir)." }

if (-not $PackageDir) { $PackageDir = Join-Path $InstallDir "packages" }
$reqDir = Join-Path $DataDir "updates\requests"
New-Item -ItemType Directory -Path $reqDir -Force | Out-Null
$stagedSetup = ""

try {
  if ($FromRequest) {
    $reqPath = Join-Path $reqDir "request.json"
    if (-not (Test-Path -LiteralPath $reqPath)) { throw "No request.json in $reqDir" }
    $req = Get-Content -LiteralPath $reqPath -Raw | ConvertFrom-Json
    $requestId = [Guid]::Empty
    if (-not [Guid]::TryParse("$($req.id)", [ref]$requestId) -or $requestId -eq [Guid]::Empty) { throw "Update request ID is invalid." }
    $trustedSetup = Get-TrustedInstaller -root $PackageDir -version "$($req.version)" -requestHash "$($req.sha256)"
    Assert-PublisherSignature $trustedSetup $PublisherThumbprint
    $stagedSetup = Copy-ToSystemStaging $trustedSetup "$($req.sha256)" $PublisherThumbprint
    $SetupExe = $stagedSetup
    Write-Status $reqDir @{ state = "running"; id = "$requestId"; version = "$($req.version)"; message = "Signed installer staged and verified." }
    if ($VerifyOnly) {
      Write-Status $reqDir @{ state = "verified"; id = "$requestId"; version = "$($req.version)"; message = "Installer verification passed." }
      Write-Host "Installer verification passed."
      return
    }
  }

  if (-not (Test-Path -LiteralPath $SetupExe)) { throw "Installer not found: $SetupExe" }
  $port = 0
  $sf = Join-Path $InstallDir "install.json"
  if (Test-Path -LiteralPath $sf) {
    $st = Get-Content -LiteralPath $sf -Raw | ConvertFrom-Json
    if ($st.PSObject.Properties["Port"]) { $port = [int]$st.Port }
  }
  if ($port -eq 8091 -or $port -eq 8080) { throw "Refusing port $port (dev instance)." }

  Write-Host "Installing $SetupExe"
  $p = Start-Process -FilePath $SetupExe -ArgumentList "/Q" -Wait -PassThru
  if ($p.ExitCode -ne 0) {
    Write-Status $reqDir @{ state = "failed"; message = "Installer exit $($p.ExitCode)."; setupExe = $SetupExe }
    throw "Installer exit $($p.ExitCode)"
  }
  Write-Status $reqDir @{ state = "applied"; message = "Update applied."; setupExe = $SetupExe }
  Write-Host "Update applied."
}
catch {
  Write-Status $reqDir @{ state = "failed"; message = ("$($_.Exception.Message)" + "").Substring(0, [Math]::Min(500, ("$($_.Exception.Message)").Length)) }
  throw
}
finally {
  if ($stagedSetup -and (Test-Path -LiteralPath $stagedSetup -PathType Leaf)) {
    Remove-Item -LiteralPath (Split-Path -Parent $stagedSetup) -Recurse -Force -ErrorAction SilentlyContinue
  }
}
