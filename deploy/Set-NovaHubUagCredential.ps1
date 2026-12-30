<#
.SYNOPSIS
  Stores the read-only UAG Monitoring account password as a DPAPI (LocalMachine) protected file. Run on the Nova Hub server as an administrator.

.DESCRIPTION
  The UAG tab (Infrastructure > UAG) reads GET https://<uag>:9443/rest/v1/monitor/stats on each Unified Access Gateway
  with a UAG admin user that has only the Monitoring role. This script never prints or logs the password and never
  contacts a UAG. Afterwards set, in <DataDir>\appsettings.Local.json (%ProgramData%\NovaHub, D:\NovaHub, ...):

    "Reach": { "Insights": { "Uag": {
        "Appliances": [ { "Name": "<UAG name>", "AdminUrl": "https://<uag>:9443", "Site": "<site>" } ],
        "Username": "<UAG monitoring user>",
        "PasswordFile": "%ProgramData%\\NovaHub\\secrets\\uag-monitor.bin" } } }

  then restart the service. The file can only be decrypted on this machine.

.PARAMETER Path
  Output file. Default %ProgramData%\NovaHub\secrets\uag-monitor.bin.

.PARAMETER ServiceAccount
  Account the Nova Hub service runs as (gets read access). Default: NT SERVICE\NovaHub.

.PARAMETER Remove
  Deletes the file (the UAG tab shows "Not configured" after the next start).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$Path = '',
    [string]$ServiceAccount = '',
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'
if (-not $Path) { $Path = Join-Path $env:ProgramData 'NovaHub\secrets\uag-monitor.bin' }
if (-not $ServiceAccount) { $ServiceAccount = 'NT SERVICE\NovaHub' }
# DPAPI entropy: the backend reads the same constant.
$entropy = [Text.Encoding]::UTF8.GetBytes('NovaHub.UagMonitor.v1')

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated PowerShell (Run as administrator).'
}

if ($Remove) {
    if (Test-Path -LiteralPath $Path) {
        if ($PSCmdlet.ShouldProcess($Path, 'Delete UAG monitoring password file')) { Remove-Item -LiteralPath $Path -Force; Write-Host "Removed $Path" }
    } else { Write-Host "Nothing to remove at $Path" }
    return
}

Add-Type -AssemblyName System.Security
$secure = Read-Host -AsSecureString -Prompt 'UAG monitoring account password (not shown)'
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

if (-not $PSCmdlet.ShouldProcess($Path, 'Write DPAPI-protected UAG monitoring password')) { return }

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

Write-Host "Saved (DPAPI LocalMachine) to $Path. Set Reach:Insights:Uag:PasswordFile to this path, then restart the service."
