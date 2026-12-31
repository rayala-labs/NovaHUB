<#
.SYNOPSIS
  Builds the offline install package for Nova Hub (Python/FastAPI backend + React UI).

.DESCRIPTION
  Output (-OutDir, default <repo>\package):
    python\       copy of the portable CPython 3.12 given by -PythonDir (site-packages and tests left out)
    wheelhouse\   win_amd64 / cp312 wheels for requirements.txt and requirements-service.txt
    app\          hhd\, collectors\, wwwroot\ (built UI), appsettings.json, appsettings.Production.json, requirements*.txt
    deploy\       install and credential scripts
    tools\        nssm.exe when -NssmPath is given
    manifest.json versions, git commit, file hashes

  The wheelhouse is copied from -WheelhouseDir when given, otherwise downloaded once with pip (needs PyPI access on the
  build machine only; the target server installs offline). Nothing here installs anything on the build machine.

.EXAMPLE
  .\deploy\Build-NovaHubPackage.ps1 -PythonDir D:\tools\python312 -OutDir D:\hhd-package
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$PythonDir,
  [string]$OutDir = "",
  [string]$WheelhouseDir = "",
  [string]$NssmPath = "",
  [string]$NodeDir = "",
  [string]$RelayInstallerPath = "",
  [string]$RelayExpectedSignerSubject = "",
  [string]$RelayExpectedSignerThumbprint = "",
  [string]$RelayUnsignedSha256 = "",
  [switch]$SkipWebBuild
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $Root "package" }
$py = Join-Path $PythonDir "python.exe"
if (-not (Test-Path -LiteralPath $py)) { throw "No python.exe in $PythonDir" }
$ver = (& $py -c "import sys;print('%d.%d.%d' % sys.version_info[:3])").Trim()
if (-not $ver.StartsWith("3.12.")) { throw "Python 3.12 required (found $ver)" }

function Copy-Tree([string]$from, [string]$to, [string[]]$xd = @(), [string[]]$xf = @()) {
  $argv = @($from, $to, "/MIR", "/NFL", "/NDL", "/NJH", "/NJS", "/NP", "/R:1", "/W:1", "/XD", "__pycache__", ".pytest_cache") + $xd
  if ($xf.Count) { $argv += "/XF"; $argv += $xf }
  & robocopy.exe @argv | Out-Null
  if ($LASTEXITCODE -ge 8) { throw "robocopy $from -> $to failed ($LASTEXITCODE)" }
}

if (Test-Path -LiteralPath $OutDir) { Remove-Item -LiteralPath $OutDir -Recurse -Force }
New-Item -ItemType Directory -Path $OutDir | Out-Null

Write-Host "==> Web UI" -ForegroundColor Cyan
$web = Join-Path $Root "web"
if (-not $SkipWebBuild) {
  if ($NodeDir) { $env:PATH = "$NodeDir;$env:PATH" }
  Push-Location $web
  try { & npm.cmd ci --no-audit --no-fund; if ($LASTEXITCODE) { throw "npm ci failed" }; & npm.cmd run build; if ($LASTEXITCODE) { throw "npm run build failed" } }
  finally { Pop-Location }
}
if (-not (Test-Path -LiteralPath (Join-Path $web "dist\index.html"))) { throw "web\dist\index.html missing; build the UI first." }

Write-Host "==> App" -ForegroundColor Cyan
$be = Join-Path $Root "backend"
$app = Join-Path $OutDir "app"
Copy-Tree (Join-Path $be "hhd") (Join-Path $app "hhd")
Copy-Tree (Join-Path $be "collectors") (Join-Path $app "collectors")
Copy-Item -Path (Join-Path $be "appsettings.json"), (Join-Path $be "appsettings.Production.json"), (Join-Path $be "requirements.txt"), (Join-Path $be "requirements-service.txt") -Destination $app
Copy-Tree (Join-Path $web "dist") (Join-Path $app "wwwroot")
Copy-Item -LiteralPath (Join-Path $Root "LICENSE"), (Join-Path $Root "NOTICE") -Destination $app
if ($RelayInstallerPath -and $RelayUnsignedSha256) {
  # Unsigned Relay installer: the approved SHA-256 is pinned inside the application tree and re-checked at each download.
  if ($RelayExpectedSignerSubject -or $RelayExpectedSignerThumbprint) { throw "Use either -RelayUnsignedSha256 or the signer parameters, not both." }
  if ($RelayUnsignedSha256 -notmatch '^[0-9A-Fa-f]{64}$') { throw "-RelayUnsignedSha256 must be a SHA-256 value." }
  $relayExe = (Resolve-Path -LiteralPath $RelayInstallerPath).Path
  if ((Split-Path -Leaf $relayExe) -notmatch '^NovaHub-Relay-Setup-\d+\.\d+\.\d+\.exe$') { throw "Relay installer name must be NovaHub-Relay-Setup-<version>.exe." }
  if ((Get-FileHash -Algorithm SHA256 -LiteralPath $relayExe).Hash -ne $RelayUnsignedSha256) { throw "Relay installer does not match -RelayUnsignedSha256." }
  $relayDir = Join-Path $app "relay-packages"
  New-Item -ItemType Directory -Path $relayDir -Force | Out-Null
  Copy-Item -LiteralPath $relayExe -Destination $relayDir
  [IO.File]::WriteAllText((Join-Path $relayDir "approved-sha256.txt"), $RelayUnsignedSha256.ToUpperInvariant(),
    (New-Object Text.ASCIIEncoding))
}
elseif ($RelayInstallerPath) {
  if (-not $RelayExpectedSignerSubject -or -not $RelayExpectedSignerThumbprint) {
    throw "-RelayInstallerPath needs -RelayExpectedSignerSubject and -RelayExpectedSignerThumbprint, or -RelayUnsignedSha256."
  }
  $relayExe = (Resolve-Path -LiteralPath $RelayInstallerPath).Path
  $relayRelease = $relayExe + ".release.json"
  if (-not (Test-Path -LiteralPath $relayRelease)) { throw "Signed Relay release metadata is missing: $relayRelease" }
  $meta = Get-Content -LiteralPath $relayRelease -Raw | ConvertFrom-Json
  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $relayExe).Hash
  if ($meta.signed -ne $true -or "$($meta.sha256)" -ne $actual) { throw "Relay installer is unsigned or its release hash does not match." }
  $signature = Get-AuthenticodeSignature -LiteralPath $relayExe
  if ($signature.Status -ne "Valid" -or -not $signature.SignerCertificate) {
    throw "Relay installer Authenticode signature is not valid: $($signature.Status)."
  }
  $expectedThumbprint = $RelayExpectedSignerThumbprint.Replace(" ", "").ToUpperInvariant()
  if ("$($signature.SignerCertificate.Subject)" -cne $RelayExpectedSignerSubject -or
      "$($signature.SignerCertificate.Thumbprint)".ToUpperInvariant() -cne $expectedThumbprint -or
      "$($meta.signer)" -cne $RelayExpectedSignerSubject -or
      "$($meta.thumbprint)" -cne "$($signature.SignerCertificate.Thumbprint)") {
    throw "Relay installer signer does not match the approved signer metadata."
  }
  $relayDir = Join-Path $app "relay-packages"
  New-Item -ItemType Directory -Path $relayDir -Force | Out-Null
  Copy-Item -LiteralPath $relayExe, $relayRelease -Destination $relayDir
  [IO.File]::WriteAllText((Join-Path $relayDir "approved-signer.txt"), $expectedThumbprint,
    (New-Object Text.ASCIIEncoding))
}

Write-Host "==> Python $ver" -ForegroundColor Cyan
$pyOut = Join-Path $OutDir "python"
Copy-Tree $PythonDir $pyOut @((Join-Path $PythonDir "Lib\site-packages"), (Join-Path $PythonDir "Lib\test"), (Join-Path $PythonDir "Lib\idlelib"), (Join-Path $PythonDir "Doc"))
New-Item -ItemType Directory -Path (Join-Path $pyOut "Lib\site-packages") -Force | Out-Null
# Portable pip/launcher EXEs embed the build-machine absolute path; install uses python.exe -m pip / -m venv only.
$pyScripts = Join-Path $pyOut "Scripts"
if (Test-Path -LiteralPath $pyScripts) {
  Get-ChildItem -LiteralPath $pyScripts -File -Filter "*.exe" -ErrorAction SilentlyContinue | Remove-Item -Force
  Get-ChildItem -LiteralPath $pyScripts -File -Filter "pip*" -ErrorAction SilentlyContinue | Remove-Item -Force
}
# Fail if the build-host path survives in any file: the full -PythonDir path and its distinctive parent folder names,
# as single-byte or UTF-16 text.
$pyResolved = (Resolve-Path -LiteralPath $PythonDir).ProviderPath.TrimEnd('\')
$denySkip = @('tools', 'bin', 'usr', 'opt', 'var', 'tmp', 'temp', 'Users', 'AppData', 'Local', 'Roaming',
  'Program Files', 'Program Files (x86)', 'Windows', 'System32')
$deny = @($pyResolved, $pyResolved.Replace('\', '/'), $pyResolved.Replace('\', '\\'))
$parent = [IO.Path]::GetDirectoryName($pyResolved)
while ($parent -and [IO.Path]::GetFileName($parent)) {
  $leaf = [IO.Path]::GetFileName($parent)
  if ($leaf.Length -ge 4 -and $denySkip -notcontains $leaf) { $deny += $leaf }
  $parent = [IO.Path]::GetDirectoryName($parent)
}
$latin1 = [Text.Encoding]::GetEncoding(28591)
$needles = @($deny | Select-Object -Unique | ForEach-Object { $_; $latin1.GetString([Text.Encoding]::Unicode.GetBytes($_)) })
foreach ($file in Get-ChildItem -LiteralPath $pyOut -Recurse -File -Force -ErrorAction Stop) {
  $text = $latin1.GetString([IO.File]::ReadAllBytes($file.FullName))
  foreach ($needle in $needles) {
    if ($text.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
      throw "Portable Python still contains the build-host path after scrub: $($file.FullName)"
    }
  }
}

Write-Host "==> Wheelhouse" -ForegroundColor Cyan
$wh = Join-Path $OutDir "wheelhouse"
New-Item -ItemType Directory -Path $wh | Out-Null
if ($WheelhouseDir) { Copy-Item -Path (Join-Path $WheelhouseDir "*.whl") -Destination $wh }
else {
  & $py -m pip download --disable-pip-version-check --only-binary=:all: --platform win_amd64 --python-version 3.12 --implementation cp `
    -r (Join-Path $be "requirements.txt") -r (Join-Path $be "requirements-service.txt") -d $wh
  if ($LASTEXITCODE) { throw "pip download failed" }
}
# Offline check: every pinned requirement must have a wheel.
$names = @(Get-ChildItem -LiteralPath $wh -Filter *.whl | ForEach-Object { ($_.Name -split "-")[0].ToLower().Replace("_", "-") })
foreach ($line in (Get-Content (Join-Path $be "requirements.txt")) + (Get-Content (Join-Path $be "requirements-service.txt"))) {
  $l = $line.Trim(); if (-not $l -or $l.StartsWith("#")) { continue }
  $n = ($l -split "==")[0].Trim().ToLower().Replace("_", "-")
  if ($names -notcontains $n) { throw "Wheelhouse has no wheel for $n" }
}

Write-Host "==> Scripts" -ForegroundColor Cyan
$dep = Join-Path $OutDir "deploy"
New-Item -ItemType Directory -Path $dep | Out-Null
Copy-Item -Path (Join-Path $PSScriptRoot "*.ps1"), (Join-Path $PSScriptRoot "README.md") -Destination $dep
Get-ChildItem -LiteralPath $dep -Filter "Build-*.ps1" | Remove-Item -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot "Setup.cmd") -Destination $dep
# hub.ico beside deploy scripts for the setup wizard taskbar / title bar (also in app\wwwroot from the web build).
$hubIco = Join-Path $Root "web\public\hub.ico"
if (Test-Path -LiteralPath $hubIco) { Copy-Item -LiteralPath $hubIco -Destination (Join-Path $dep "hub.ico") -Force }
# Monitoring Employee Essentials starter tiles (UI Import JSON).
$exSrc = Join-Path $PSScriptRoot "examples"
if (Test-Path -LiteralPath $exSrc) {
  $exDst = Join-Path $dep "examples"
  New-Item -ItemType Directory -Path $exDst -Force | Out-Null
  Copy-Item -Path (Join-Path $exSrc "*") -Destination $exDst -Recurse -Force
}
if ($NssmPath) { New-Item -ItemType Directory -Path (Join-Path $OutDir "tools") | Out-Null; Copy-Item -LiteralPath $NssmPath -Destination (Join-Path $OutDir "tools\nssm.exe") }

$commit = ""
try { $commit = (& git -C $Root rev-parse --short HEAD 2>$null) } catch { }
# The account menu shows "Nova Hub <version> · <commit>" from this file (same source as /api/health).
[IO.File]::WriteAllText((Join-Path $app "hhd\build_info.json"), (@{ commit = "$commit" } | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
$files = Get-ChildItem -LiteralPath $app -Recurse -File | ForEach-Object {
  [ordered]@{ path = $_.FullName.Substring($OutDir.Length + 1); sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLower() }
}
$appVer = ""
$m = Select-String -LiteralPath (Join-Path $be "hhd\context.py") -Pattern 'VERSION = .*"(\d+\.\d+\.\d+)"' | Select-Object -First 1
if ($m) { $appVer = $m.Matches[0].Groups[1].Value }
$manifest = [ordered]@{ product = "Nova Hub"; version = $appVer; builtAt = (Get-Date).ToString("o"); commit = "$commit"; python = $ver
  wheels = @(Get-ChildItem -LiteralPath $wh -Filter *.whl | ForEach-Object Name); files = @($files) }
[IO.File]::WriteAllText((Join-Path $OutDir "manifest.json"), ($manifest | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
Write-Host "Package ready: $OutDir ($(@($files).Count) app files, $((Get-ChildItem $wh -Filter *.whl).Count) wheels)" -ForegroundColor Green
Write-Host "Install: .\deploy\Install-NovaHub.ps1 -PackageDir `"$OutDir`" -WhatIf   (then without -WhatIf, elevated)"
