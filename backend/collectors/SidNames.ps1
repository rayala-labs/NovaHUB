<#
.SYNOPSIS
  DOMAIN\sam for SIDs that no configured AD domain returned (users of other trusted domains).
  Also the display name and UPN, read with the Hub server's own domain identity (no bind account, no credential).
.DESCRIPTION
  Reads { "sids": ["S-1-5-21-..."] } from stdin and writes { "ok": true, "found": { "<sid>": "DOMAIN\\sam" | { "name", "displayName", "upn" } } } to stdout.
  Uses the Windows SID lookup of the Hub server (the same lookup File Explorer uses for owners), then one read-only LDAP bind by SID for the
  display name and UPN, stopped after 40 seconds so the call always returns. Read-only.
#>
$ErrorActionPreference = 'Stop'
$out = @{ ok = $true; found = @{} }
try {
    $req = [Console]::In.ReadToEnd() | ConvertFrom-Json
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    foreach ($s in @($req.sids | Where-Object { $_ } | Select-Object -First 2000)) {
        try {
            $n = (New-Object System.Security.Principal.SecurityIdentifier([string]$s)).Translate([System.Security.Principal.NTAccount]).Value
            if (-not $n) { continue }
            $d = @{ name = [string]$n }
            if ($sw.Elapsed.TotalSeconds -lt 40) {
                try {
                    $e = [ADSI]("LDAP://<SID=" + [string]$s + ">")
                    $dn = [string]$e.Properties['displayName'].Value
                    $up = [string]$e.Properties['userPrincipalName'].Value
                    if ($dn) { $d.displayName = $dn }
                    if ($up) { $d.upn = $up }
                } catch { }
            }
            if ($d.Count -gt 1) { $out.found[[string]$s] = $d } else { $out.found[[string]$s] = $d.name }
        } catch { }
    }
} catch {
    $out = @{ ok = $false; errorType = $_.Exception.GetType().Name; error = $_.Exception.Message }
}
$out | ConvertTo-Json -Depth 4 -Compress
