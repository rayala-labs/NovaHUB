<#
.SYNOPSIS
  Verifies and publishes a Platform-signed Nova Hub Relay installer for authenticated Hub download.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$InstallerPath,
  [Parameter(Mandatory = $true)][string]$ExpectedSignerSubject,
  [Parameter(Mandatory = $true)][string]$ExpectedSignerThumbprint,
  [string]$PackageDir = "$env:ProgramData\NovaHub\relay\packages"
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Publishing a Relay installer requires an elevated local Administrator."
}
$source = (Resolve-Path -LiteralPath $InstallerPath).Path
$name = Split-Path -Leaf $source
if ($name -notmatch '^NovaHub-Relay-Setup-(\d+\.\d+\.\d+)\.exe$') {
  throw "Relay installer name must be NovaHub-Relay-Setup-<version>.exe."
}
$version = $Matches[1]
$signature = Get-AuthenticodeSignature -LiteralPath $source
if ($signature.Status -ne "Valid" -or -not $signature.SignerCertificate) {
  throw "Relay installer Authenticode signature is not valid: $($signature.Status)."
}
if ("$($signature.SignerCertificate.Subject)" -cne $ExpectedSignerSubject) {
  throw "Relay installer signer does not match the approved signer subject."
}
$expectedThumbprint = $ExpectedSignerThumbprint.Replace(" ", "").ToUpperInvariant()
if ("$($signature.SignerCertificate.Thumbprint)".ToUpperInvariant() -cne $expectedThumbprint) {
  throw "Relay installer signer does not match the approved certificate thumbprint."
}
$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $source).Hash
New-Item -ItemType Directory -Path $PackageDir -Force | Out-Null
& icacls.exe $PackageDir "/inheritance:r" | Out-Null
if ($LASTEXITCODE) { throw "Could not remove inherited permissions from the Relay package folder." }
& icacls.exe $PackageDir "/grant:r" "SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" "NT SERVICE\NovaHub:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE) { throw "Could not secure the Relay package folder." }
$target = Join-Path $PackageDir $name
Copy-Item -LiteralPath $source -Destination $target -Force
$release = [ordered]@{
  product = "Nova Hub Relay"; version = $version; signed = $true
  signer = "$($signature.SignerCertificate.Subject)"; thumbprint = "$($signature.SignerCertificate.Thumbprint)"
  sha256 = $hash; publishedAt = (Get-Date).ToString("o")
}
[IO.File]::WriteAllText(($target + ".release.json"), ($release | ConvertTo-Json -Depth 3),
  (New-Object Text.UTF8Encoding($false)))
Write-Host "Published $target" -ForegroundColor Green
Write-Host "SHA256 $hash"
