[CmdletBinding()]
param(
  [byte[]]$TrustedBootstrapBytes = $null,
  [string]$ExpectedBootstrapHash = "",
  [string]$SourceDirectory = "",
  [switch]$Elevated
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$TrustedZipSha256 = "__TRUSTED_ZIP_SHA256__"
$TrustedManifestSha256 = "__TRUSTED_MANIFEST_SHA256__"
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  if ($Elevated) { throw "Nova Hub Relay installation requires Windows administrator credentials." }
  if ($null -eq $TrustedBootstrapBytes -or -not $TrustedBootstrapBytes.Length) {
    $self = $MyInvocation.MyCommand.Path
    if ([string]::IsNullOrWhiteSpace($self)) { throw "The Relay setup bootstrap source is missing." }
    $TrustedBootstrapBytes = [IO.File]::ReadAllBytes($self)
    $ExpectedBootstrapHash = [IO.Path]::GetFileNameWithoutExtension($self)
    $SourceDirectory = Split-Path -Parent $self
  }
  $sha256 = [Security.Cryptography.SHA256]::Create()
  try {
    $actualSelf = [BitConverter]::ToString($sha256.ComputeHash($TrustedBootstrapBytes)).Replace("-", "")
  }
  finally {
    $sha256.Dispose()
  }
  if ($ExpectedBootstrapHash -notmatch '^[0-9A-Fa-f]{64}$' -or
      $actualSelf -cne $ExpectedBootstrapHash.ToUpperInvariant() -or
      [string]::IsNullOrWhiteSpace($SourceDirectory)) {
    throw "The Relay setup bootstrap is not trusted."
  }
  $scriptBase64 = [Convert]::ToBase64String($TrustedBootstrapBytes)
  $safeStage = ([IO.Path]::GetFullPath($SourceDirectory)).Replace("'", "''")
  $command = "& { `$s=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$scriptBase64')); & ([ScriptBlock]::Create(`$s)) -Elevated -SourceDirectory '$safeStage'; exit `$LASTEXITCODE }"
  $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
  try {
    $process = Start-Process -FilePath "powershell.exe" -Verb RunAs -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", $encoded) -Wait -PassThru
  }
  catch {
    throw "Windows administrator elevation was cancelled or refused."
  }
  if ($process.ExitCode) { throw "Elevated Nova Hub Relay setup failed with exit code $($process.ExitCode)." }
  return
}
if (-not $Elevated -or [string]::IsNullOrWhiteSpace($SourceDirectory)) {
  throw "The elevated Relay setup source is invalid."
}
$sourceZip = Join-Path ([IO.Path]::GetFullPath($SourceDirectory)) "NovaHubRelay.zip"
if (-not (Test-Path -LiteralPath $sourceZip -PathType Leaf)) { throw "The embedded Relay package is missing." }
$trustedRoot = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
if ([string]::IsNullOrWhiteSpace($trustedRoot) -or -not (Test-Path -LiteralPath $trustedRoot -PathType Container)) {
  throw "The trusted Windows installation directory is unavailable."
}
$stage = Join-Path $trustedRoot ("NovaHubRelayInstaller-" + [Guid]::NewGuid().ToString("N"))
[void](New-Item -ItemType Directory -Path $stage -Force)
& icacls.exe $stage "/inheritance:r" "/grant:r" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE) { throw "Could not secure the elevated Relay extraction directory." }
$zip = Join-Path $stage "NovaHubRelay.zip"
try {
  $input = New-Object IO.FileStream($sourceZip, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
  try {
    $output = New-Object IO.FileStream($zip, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $input.CopyTo($output) } finally { $output.Dispose() }
  }
  finally {
    $input.Dispose()
  }
  if ($TrustedZipSha256 -notmatch '^[0-9A-Fa-f]{64}$' -or
      (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash -cne $TrustedZipSha256.ToUpperInvariant()) {
    throw "The embedded Relay package hash is not trusted."
  }
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $package = Join-Path $stage "package"
  [IO.Compression.ZipFile]::ExtractToDirectory($zip, $package)
  & (Join-Path $package "deploy\Install-NovaHubRelay.ps1") -PackageDir $package -TrustedManifestSha256 $TrustedManifestSha256
  if ($LASTEXITCODE) { throw "Nova Hub Relay installation failed with exit code $LASTEXITCODE." }
}
finally {
  if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
}
