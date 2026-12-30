<#
.SYNOPSIS
  Stores the alarm poller's service password as a DPAPI (LocalMachine) protected file. Run on the Nova Hub server as an administrator.

.DESCRIPTION
  The background alarm poller signs in to the Connection Servers with a read-only service account (Horizon Administrators
  role with read-only privileges is enough) and only makes GET calls. This script never prints or logs the password and
  never touches Horizon. Afterwards set, in <DataDir>\appsettings.Local.json (%ProgramData%\NovaHub, D:\NovaHub, ...):

    "Reach": { "Alarms": { "Poller": {
        "Servers": [ "https://<connection-server>" ],
        "Domain": "<DOMAIN>", "Username": "<service account>",
        "PasswordFile": "%ProgramData%\\NovaHub\\secrets\\alarm-poller.bin" } } }

  then restart the service. The file can only be decrypted on this machine.

.PARAMETER Path
  Output file. Default %ProgramData%\NovaHub\secrets\alarm-poller.bin.

.PARAMETER ServiceAccount
  Account the Nova Hub service runs as (gets read access). Default: NT SERVICE\NovaHub.

.PARAMETER Remove
  Deletes the file (the poller turns itself off at the next start).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$Path = '',
    [string]$ServiceAccount = '',
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'
if (-not $Path) { $Path = Join-Path $env:ProgramData 'NovaHub\secrets\alarm-poller.bin' }
if (-not $ServiceAccount) { $ServiceAccount = 'NT SERVICE\NovaHub' }
# DPAPI entropy: the backend reads the same constant.
$entropy = [Text.Encoding]::UTF8.GetBytes('NovaHub.AlarmPoller.v1')

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated PowerShell (Run as administrator).'
}

if ($Remove) {
    if (Test-Path -LiteralPath $Path) {
        if ($PSCmdlet.ShouldProcess($Path, 'Delete alarm poller password file')) { Remove-Item -LiteralPath $Path -Force; Write-Host "Removed $Path" }
    } else { Write-Host "Nothing to remove at $Path" }
    return
}

Add-Type -AssemblyName System.Security
$secure = Read-Host -AsSecureString -Prompt 'Alarm poller service account password (not shown)'
if ($secure.Length -eq 0) { throw 'No password entered; nothing written.' }

$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
$plain = $null
$bytes = $null
try {
    $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    $bytes = [Text.Encoding]::UTF8.GetBytes($plain)
    $protected = [Security.Cryptography.ProtectedData]::Protect($bytes, $entropy, [Security.Cryptography.DataProtectionScope]::LocalMachine)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    if ($bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
    $plain = $null
}

if (-not $PSCmdlet.ShouldProcess($Path, 'Write DPAPI-protected alarm poller password')) { return }

$dir = Split-Path -Parent $Path
if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
[IO.File]::WriteAllBytes($Path, $protected)

# Only Administrators, SYSTEM and the service account can read it.
$acl = New-Object Security.AccessControl.FileSecurity
$acl.SetAccessRuleProtection($true, $false)
foreach ($id in @('BUILTIN\Administrators', 'NT AUTHORITY\SYSTEM')) {
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'Allow')))
}
try {
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($ServiceAccount, 'Read', 'Allow')))
} catch {
    Write-Warning "Could not grant $ServiceAccount read access ($($_.Exception.Message)). Grant the service account read on $Path."
}
Set-Acl -LiteralPath $Path -AclObject $acl

Write-Host "Saved (DPAPI LocalMachine) to $Path. Set Reach:Alarms:Poller:PasswordFile to this path, then restart the service."
