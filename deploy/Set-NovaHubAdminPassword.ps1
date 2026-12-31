<#
.SYNOPSIS
  Sets (or resets) the password of the built-in Nova Hub "admin" account. Run on the Hub server as an administrator.

.DESCRIPTION
  Prompts for the password twice (not shown), then pipes it on stdin to
    <InstallDir>\venv\Scripts\python.exe -m hhd --set-admin-password
  which checks the password rules (HelpDesk:AppAuth:MinPasswordLength, default 12), stores only a PBKDF2-SHA256 hash in the
  Hub SQLite store (<DataDir>\data, the same settings the service uses),
  clears any lockout on admin, and exits. The password is never written to disk, logged or put on a command line.
  It doesn't touch Horizon and doesn't start the web app.

  Use it at install time (instead of the first-run setup screen) or to recover a lost admin password.
  Restart the service afterwards so existing admin sessions end.

.PARAMETER InstallDir
  Folder given to Install-NovaHub.ps1 (holds python, venv, app). Default: C:\Program Files\Nova Hub.
.PARAMETER DataDir
  Data folder given to Install-NovaHub.ps1. Default: the one recorded in <InstallDir>\install.json, else %ProgramData%\NovaHub.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'Nova Hub'),
    [string]$DataDir = (Join-Path $env:ProgramData 'NovaHub'),
    [string]$ServiceName = 'NovaHub'
)
$AppPath = Join-Path $InstallDir 'app'
# Installs made by Setup-NovaHub.ps1 record their data folder (for example D:\NovaHub) in install.json.
if (-not $PSBoundParameters.ContainsKey('DataDir')) {
    $state = Join-Path $InstallDir 'install.json'
    if (Test-Path -LiteralPath $state) { try { $j = Get-Content -LiteralPath $state -Raw | ConvertFrom-Json; if ($j.DataDir) { $DataDir = $j.DataDir }; if (-not $PSBoundParameters.ContainsKey('ServiceName') -and $j.ServiceName) { $ServiceName = $j.ServiceName } } catch { } }
}

$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated PowerShell (Run as administrator).'
}

$exe = Join-Path $InstallDir 'venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw "Not found: $exe (use -InstallDir)." }

$first = Read-Host -AsSecureString -Prompt 'New Nova Hub admin password (not shown)'
$second = Read-Host -AsSecureString -Prompt 'Type it again'

$b1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($first)
$b2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($second)
$p1 = $null; $p2 = $null
try {
    $p1 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b1)
    $p2 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b2)
    if ([string]::IsNullOrEmpty($p1)) { throw 'No password entered; nothing changed.' }
    if ($p1 -cne $p2) { throw "The two passwords don't match; nothing changed." }

    # Same settings/ProgramData resolution as the service: run from the app folder.
    Push-Location -LiteralPath $AppPath
    try {
        $env:HHD_SERVICE = '1'
        $env:HHD_CONFIG = Join-Path $DataDir 'appsettings.Local.json'
        $env:HelpDesk__DataDirectory = Join-Path $DataDir 'data'
        $p1 | & $exe -m hhd --set-admin-password
        $code = $LASTEXITCODE
    } finally {
        Pop-Location
        foreach ($n in 'HHD_SERVICE', 'HHD_CONFIG', 'HelpDesk__DataDirectory') { Remove-Item "Env:\$n" -ErrorAction SilentlyContinue }
    }
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b1)
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b2)
    $p1 = $null; $p2 = $null
}

switch ($code) {
    0 { Write-Host "Done. Restart the $ServiceName service so old admin sessions end." }
    2 { throw 'Password rejected (too short or contains the user name). Nothing changed.' }
    3 { throw 'The admin account could not be updated. See the message above.' }
    default { throw "python -m hhd --set-admin-password exited with code $code." }
}
