<#
.SYNOPSIS
  Builds the separate offline Nova Hub Relay ZIP and Windows installer.

.DESCRIPTION
  The generic package contains no enrollment code, Hub URL, infrastructure credential, or secret.
  Signing is intentionally external. After Platform signs it, Publish-NovaHubRelayInstaller.ps1 verifies
  Authenticode and publishes the hash-bound metadata required by the Hub download endpoint.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$PythonDir,
  [string]$OutDir = "",
  [string]$WheelhouseDir = "",
  [switch]$NoExe
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $Root "dist-relay-installer" }
$py = Join-Path $PythonDir "python.exe"
if (-not (Test-Path -LiteralPath $py)) { throw "No python.exe in $PythonDir" }
$pythonVersion = (& $py -c "import sys;print('%d.%d.%d' % sys.version_info[:3])").Trim()
if (-not $pythonVersion.StartsWith("3.12.")) { throw "Python 3.12 required (found $pythonVersion)." }
$versionMatch = Select-String -LiteralPath (Join-Path $Root "backend\hhd\relay\runner.py") -Pattern '^VERSION = "(\d+\.\d+\.\d+)"$' | Select-Object -First 1
if (-not $versionMatch) { throw "Could not read the Relay version from runner.py." }
$relayVersion = $versionMatch.Matches[0].Groups[1].Value
$commit = (& git -C $Root rev-parse --short HEAD).Trim()

function Copy-Tree([string]$Source, [string]$Destination, [string[]]$ExtraExclude = @()) {
  $args = @($Source, $Destination, "/MIR", "/NFL", "/NDL", "/NJH", "/NJS", "/NP", "/R:1", "/W:1",
    "/XD", "__pycache__", ".pytest_cache") + $ExtraExclude
  & robocopy.exe @args | Out-Null
  if ($LASTEXITCODE -ge 8) { throw "robocopy $Source failed with exit code $LASTEXITCODE." }
}

if (Test-Path -LiteralPath $OutDir) { Remove-Item -LiteralPath $OutDir -Recurse -Force }
New-Item -ItemType Directory -Path $OutDir | Out-Null
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path
$package = Join-Path $OutDir "package"
$app = Join-Path $package "app"
New-Item -ItemType Directory -Path $app | Out-Null

Write-Host "==> Relay app" -ForegroundColor Cyan
Copy-Tree (Join-Path $Root "backend\hhd") (Join-Path $app "hhd")
Copy-Tree (Join-Path $Root "backend\collectors") (Join-Path $app "collectors")
Copy-Item -LiteralPath (Join-Path $Root "backend\requirements.txt"), (Join-Path $Root "backend\requirements-service.txt"),
  (Join-Path $Root "LICENSE"), (Join-Path $Root "NOTICE") -Destination $app

Write-Host "==> Python $pythonVersion" -ForegroundColor Cyan
Copy-Tree $PythonDir (Join-Path $package "python") @(
  (Join-Path $PythonDir "Lib\site-packages"), (Join-Path $PythonDir "Lib\test"),
  (Join-Path $PythonDir "Lib\idlelib"), (Join-Path $PythonDir "Doc")
)
New-Item -ItemType Directory -Path (Join-Path $package "python\Lib\site-packages") -Force | Out-Null
# pip launchers embed the build-machine path; setup uses python.exe -m pip / -m venv only.
$scripts = Join-Path $package "python\Scripts"
if (Test-Path -LiteralPath $scripts) { Remove-Item -LiteralPath $scripts -Recurse -Force }

Write-Host "==> Wheelhouse" -ForegroundColor Cyan
$wheelhouse = Join-Path $package "wheelhouse"
New-Item -ItemType Directory -Path $wheelhouse | Out-Null
if ($WheelhouseDir) {
  Copy-Item -Path (Join-Path $WheelhouseDir "*.whl") -Destination $wheelhouse
}
else {
  & $py -m pip download --disable-pip-version-check --only-binary=:all: --platform win_amd64 --python-version 3.12 `
    --implementation cp -r (Join-Path $app "requirements.txt") -r (Join-Path $app "requirements-service.txt") -d $wheelhouse
  if ($LASTEXITCODE) { throw "Relay wheel download failed." }
}

$deploy = Join-Path $package "deploy"
New-Item -ItemType Directory -Path $deploy | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot "Install-NovaHubRelay.ps1") -Destination $deploy

$files = Get-ChildItem -LiteralPath $package -Recurse -File | ForEach-Object {
  [ordered]@{ path = $_.FullName.Substring($package.Length + 1); sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLower() }
}
$manifest = [ordered]@{
  product = "Nova Hub Relay"; version = $relayVersion; contractVersion = "1.0"; hubMinimumVersion = "1.0.0"
  builtAt = (Get-Date).ToString("o"); commit = $commit; python = $pythonVersion
  signed = $false; files = @($files)
}
[IO.File]::WriteAllText((Join-Path $package "manifest.json"), ($manifest | ConvertTo-Json -Depth 5),
  (New-Object Text.UTF8Encoding($false)))
$manifestHash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $package "manifest.json")).Hash

Write-Host "==> Relay ZIP" -ForegroundColor Cyan
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = Join-Path $OutDir "NovaHub-Relay-$relayVersion.zip"
[IO.Compression.ZipFile]::CreateFromDirectory($package, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
$out = @($zip)

if (-not $NoExe) {
  Write-Host "==> Relay installer (IExpress)" -ForegroundColor Cyan
  $iexpress = Join-Path $env:SystemRoot "System32\iexpress.exe"
  if (-not (Test-Path -LiteralPath $iexpress)) { throw "iexpress.exe not found; build with -NoExe." }
  $stage = Join-Path $OutDir "exe-stage"
  New-Item -ItemType Directory -Path $stage | Out-Null
  Copy-Item -LiteralPath $zip -Destination (Join-Path $stage "NovaHubRelay.zip")
  $bootstrap = Join-Path $PSScriptRoot "Install-NovaHubRelayBootstrap.ps1"
  $zipHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash
  $bootstrapContent = (Get-Content -LiteralPath $bootstrap -Raw).Replace("__TRUSTED_ZIP_SHA256__", $zipHash).Replace("__TRUSTED_MANIFEST_SHA256__", $manifestHash)
  $bootstrapTemp = Join-Path $stage "bootstrap.tmp"
  [IO.File]::WriteAllText($bootstrapTemp, $bootstrapContent, (New-Object Text.UTF8Encoding($false)))
  $bootstrapHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $bootstrapTemp).Hash
  $bootstrapName = "$bootstrapHash.ps1"
  Move-Item -LiteralPath $bootstrapTemp -Destination (Join-Path $stage $bootstrapName)
  # The immutable SED command verifies the content-addressed bootstrap before running it. The bootstrap asks Windows
  # for Administrator elevation only when service installation begins, matching the Nova Hub installer experience.
  $launch = "powershell -nop -c `"`$p='.\%Bootstrap%';`$b=[IO.File]::ReadAllBytes(`$p);`$h=(Get-FileHash -InputStream (New-Object IO.MemoryStream(,`$b))).Hash;if(`$h-ne`$p.Substring(2,64)){exit};&([scriptblock]::Create([Text.Encoding]::UTF8.GetString(`$b))) `$b `$h `$pwd`""
  $exe = Join-Path $OutDir "NovaHub-Relay-Setup-$relayVersion.exe"
  $sed = Join-Path $stage "Relay.sed"
  $lines = @(
    "[Version]", "Class=IEXPRESS", "SEDVersion=3", "[Options]", "PackagePurpose=InstallApp",
    "ShowInstallProgramWindow=1", "HideExtractAnimation=1", "UseLongFileName=1", "InsideCompressed=0",
    "CAB_FixedSize=0", "CAB_ResvCodeSigning=0", "RebootMode=N", "InstallPrompt=%InstallPrompt%",
    "DisplayLicense=%DisplayLicense%", "FinishMessage=%FinishMessage%", "TargetName=%TargetName%",
    "FriendlyName=%FriendlyName%", "AppLaunched=%AppLaunched%", "PostInstallCmd=%PostInstallCmd%",
    "AdminQuietInstCmd=%AdminQuietInstCmd%", "UserQuietInstCmd=%UserQuietInstCmd%", "SourceFiles=SourceFiles",
    "[Strings]", "InstallPrompt=", "DisplayLicense=", "FinishMessage=", "TargetName=$exe",
    "FriendlyName=Nova Hub Relay Setup $relayVersion", "AppLaunched=$launch", "Bootstrap=$bootstrapName",
    "PostInstallCmd=<None>", "AdminQuietInstCmd=$launch",
    "UserQuietInstCmd=$launch", "FILE0=`"NovaHubRelay.zip`"",
    "FILE1=`"$bootstrapName`"",
    "[SourceFiles]", "SourceFiles0=$stage\", "[SourceFiles0]", "%FILE0%=", "%FILE1%="
  )
  [IO.File]::WriteAllLines($sed, $lines, (New-Object Text.ASCIIEncoding))
  if ($sed -match "\s") { throw "IExpress build path cannot contain spaces: $sed" }
  $p = Start-Process -FilePath $iexpress -ArgumentList @("/N", $sed) -PassThru
  if (-not $p.WaitForExit(900000)) { $p.Kill(); throw "Relay IExpress build timed out." }
  if (-not (Test-Path -LiteralPath $exe)) { throw "IExpress did not create $exe (exit $($p.ExitCode))." }
  & $py (Join-Path $PSScriptRoot "Set-SetupExeIcon.py") $exe (Join-Path $Root "web\public\hub.ico")
  if ($LASTEXITCODE) { throw "Could not set the Relay installer icon." }
  Remove-Item -LiteralPath $stage -Recurse -Force
  $out += $exe
}

$sums = $out | ForEach-Object {
  "{0}  {1}" -f (Get-FileHash -Algorithm SHA256 -LiteralPath $_).Hash.ToLower(), (Split-Path -Leaf $_)
}
[IO.File]::WriteAllLines((Join-Path $OutDir "SHA256SUMS.txt"), $sums, (New-Object Text.ASCIIEncoding))
foreach ($file in $out) {
  Write-Host ("Built {0} ({1:N1} MB)" -f $file, ((Get-Item -LiteralPath $file).Length / 1MB)) -ForegroundColor Green
}
if (-not $NoExe) {
  Write-Warning "Relay installer is unsigned. Sign it, or pin its SHA-256 with Build-NovaHubInstaller.ps1 -RelayUnsignedSha256."
}
