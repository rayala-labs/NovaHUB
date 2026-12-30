<#
.SYNOPSIS
  Builds the offline Nova Hub installer: NovaHub-<version>.zip and NovaHub-Setup-<version>.exe.

.DESCRIPTION
  Runs Build-NovaHubPackage.ps1 (portable CPython 3.12, win_amd64 wheels, built web UI, scripts), adds
  Setup.cmd at the package root, zips it, and wraps the zip in a self-extracting NovaHub-Setup.exe made with
  IExpress (part of Windows, so no extra build tools; the exe only unpacks and runs PowerShell, no compiled code of ours).

  Output (-OutDir, default <repo>\dist-installer):
    package\                                   the unpacked package (Setup.cmd, deploy\, app\, python\, wheelhouse\)
    NovaHub-<ver>.zip                       same content; unzip anywhere on the server and run Setup.cmd
    NovaHub-Setup-<ver>.exe                 double-click (interactive) or /Q (silent, defaults)
    SHA256SUMS.txt

  The build machine needs PyPI access for the wheels (or -WheelhouseDir) and Node for the UI (or -SkipWebBuild with
  web\dist already built). The target server needs nothing: no internet, no Python, no Node.

.EXAMPLE
  .\deploy\Build-NovaHubInstaller.ps1 -PythonDir D:\tools\python312 -NodeDir D:\tools\node -OutDir D:\hub-installer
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
  [switch]$SkipWebBuild,
  [switch]$NoExe
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $Root "dist-installer" }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path
$pkg = Join-Path $OutDir "package"

$b = @{ PythonDir = $PythonDir; OutDir = $pkg }
if ($WheelhouseDir) { $b.WheelhouseDir = $WheelhouseDir }
if ($NssmPath) { $b.NssmPath = $NssmPath }
if ($NodeDir) { $b.NodeDir = $NodeDir }
if ($RelayInstallerPath) {
  $b.RelayInstallerPath = $RelayInstallerPath
  $b.RelayExpectedSignerSubject = $RelayExpectedSignerSubject
  $b.RelayExpectedSignerThumbprint = $RelayExpectedSignerThumbprint
  $b.RelayUnsignedSha256 = $RelayUnsignedSha256
}
if ($SkipWebBuild) { $b.SkipWebBuild = $true }
& (Join-Path $PSScriptRoot "Build-NovaHubPackage.ps1") @b

Copy-Item -LiteralPath (Join-Path $PSScriptRoot "Setup.cmd") -Destination $pkg
$man = Get-Content -LiteralPath (Join-Path $pkg "manifest.json") -Raw | ConvertFrom-Json
$ver = "$($man.version)"; if (-not $ver) { $ver = "0.0.0" }
$tag = "$ver$(if ($man.commit) { '-' + $man.commit })"
foreach ($old in Get-ChildItem -LiteralPath $OutDir -File -Filter "NovaHub-*") { Remove-Item -LiteralPath $old.FullName -Force }

Write-Host "==> Zip" -ForegroundColor Cyan
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = Join-Path $OutDir "NovaHub-$ver.zip"
[IO.Compression.ZipFile]::CreateFromDirectory($pkg, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
$out = @($zip)

if (-not $NoExe) {
  Write-Host "==> NovaHub-Setup.exe (IExpress)" -ForegroundColor Cyan
  $iexpress = Join-Path $env:SystemRoot "System32\iexpress.exe"
  if (-not (Test-Path -LiteralPath $iexpress)) { throw "iexpress.exe not found; use -NoExe and ship the zip." }
  $stage = Join-Path $OutDir "exe-stage"
  if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
  New-Item -ItemType Directory -Path $stage | Out-Null
  Copy-Item -LiteralPath $zip -Destination (Join-Path $stage "NovaHub.zip")
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot "Install-Bootstrap.ps1") -Destination $stage
  [IO.File]::WriteAllText((Join-Path $stage "Install.cmd"), "@echo off`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%~dp0Install-Bootstrap.ps1`" %*`r`nexit /b %ERRORLEVEL%`r`n", (New-Object Text.ASCIIEncoding))
  $exe = Join-Path $OutDir "NovaHub-Setup-$ver.exe"
  $sed = Join-Path $stage "NovaHub.sed"
  $lines = @(
    "[Version]", "Class=IEXPRESS", "SEDVersion=3",
    "[Options]", "PackagePurpose=InstallApp", "ShowInstallProgramWindow=1", "HideExtractAnimation=1", "UseLongFileName=1",
    "InsideCompressed=0", "CAB_FixedSize=0", "CAB_ResvCodeSigning=0", "RebootMode=N",
    "InstallPrompt=%InstallPrompt%", "DisplayLicense=%DisplayLicense%", "FinishMessage=%FinishMessage%", "TargetName=%TargetName%",
    "FriendlyName=%FriendlyName%", "AppLaunched=%AppLaunched%", "PostInstallCmd=%PostInstallCmd%",
    "AdminQuietInstCmd=%AdminQuietInstCmd%", "UserQuietInstCmd=%UserQuietInstCmd%", "SourceFiles=SourceFiles",
    "[Strings]", "InstallPrompt=", "DisplayLicense=", "FinishMessage=", "TargetName=$exe", "FriendlyName=Nova Hub Setup $tag",
    "AppLaunched=cmd.exe /c Install.cmd", "PostInstallCmd=<None>",
    "AdminQuietInstCmd=cmd.exe /c Install.cmd -Silent", "UserQuietInstCmd=cmd.exe /c Install.cmd -Silent",
    "FILE0=`"NovaHub.zip`"", "FILE1=`"Install.cmd`"", "FILE2=`"Install-Bootstrap.ps1`"",
    "[SourceFiles]", "SourceFiles0=$stage\",
    "[SourceFiles0]", "%FILE0%=", "%FILE1%=", "%FILE2%=")
  [IO.File]::WriteAllLines($sed, $lines, (New-Object Text.ASCIIEncoding))
  # IExpress /N /Q with a quoted SED path exits 1 and writes nothing; /N with a plain path (no spaces) works.
  if ($sed -match '\s') { throw "Build path has spaces, which IExpress cannot take: $sed. Use an -OutDir without spaces." }
  if (Test-Path -LiteralPath $exe) { Remove-Item -LiteralPath $exe -Force }
  $p = Start-Process -FilePath $iexpress -ArgumentList @("/N", $sed) -PassThru
  if (-not $p.WaitForExit(900000)) { $p.Kill(); throw "IExpress did not finish in 15 minutes. Ship the zip instead (-NoExe)." }
  if (-not (Test-Path -LiteralPath $exe)) { throw "IExpress did not produce $exe (exit $($p.ExitCode)). Ship the zip instead (-NoExe)." }
  # IExpress ships the PowerShell-looking stub icon. Stamp web/public/hub.ico onto the exe (group 3000).
  $icon = Join-Path $Root "web\public\hub.ico"
  & (Join-Path $PythonDir "python.exe") (Join-Path $PSScriptRoot "Set-SetupExeIcon.py") $exe $icon
  if ($LASTEXITCODE) { throw "Could not set the Hub icon on $exe" }
  Remove-Item -LiteralPath $stage -Recurse -Force
  $out += $exe
}

$sums = $out | ForEach-Object { "{0}  {1}" -f (Get-FileHash -Algorithm SHA256 -LiteralPath $_).Hash.ToLower(), (Split-Path -Leaf $_) }
[IO.File]::WriteAllLines((Join-Path $OutDir "SHA256SUMS.txt"), $sums, (New-Object Text.ASCIIEncoding))
$artifacts = @()
foreach ($f in $out) {
  $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToUpperInvariant()
  $name = Split-Path -Leaf $f
  [IO.File]::WriteAllText("$f.sha256", "$hash  $name`r`n", (New-Object Text.ASCIIEncoding))
  $artifacts += [ordered]@{ fileName = $name; sha256 = $hash; sizeBytes = [long](Get-Item -LiteralPath $f).Length }
}
$release = [ordered]@{
  product = "Nova Hub"
  version = $ver
  commit = "$($man.commit)"
  packageManifestSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $pkg "manifest.json")).Hash.ToUpperInvariant()
  artifacts = $artifacts
}
[IO.File]::WriteAllText((Join-Path $OutDir "NovaHub-Release-$ver.json"), ($release | ConvertTo-Json -Depth 5),
  (New-Object Text.UTF8Encoding($false)))
foreach ($f in $out) { Write-Host ("Built {0}  ({1:N1} MB)" -f $f, ((Get-Item -LiteralPath $f).Length / 1MB)) -ForegroundColor Green }
Write-Host "Server: run NovaHub-Setup-$ver.exe (or unzip and run Setup.cmd). Silent: Setup.cmd -Silent [-DataDir E:\NovaHub] [-Port 8443]"
