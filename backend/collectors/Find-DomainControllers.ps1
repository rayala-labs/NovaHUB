<#
.SYNOPSIS
  Finds LDAPS-capable domain controllers for Nova Hub domain sign-in. Read-only.
.DESCRIPTION
  Request on stdin: { "domain": "CORP", "dnsDomain": "corp.example.com" }.
  1. DC locator: nltest /dsgetdc:<domain> /ldaponly (closest DC and our AD site).
  2. DNS SRV: _ldap._tcp.<site>._sites.dc._msdcs.<dnsDomain>, then _ldap._tcp.dc._msdcs.<dnsDomain>.
  Writes one JSON object: { servers: [fqdn...], locatorDc, site, error }.
#>
$ErrorActionPreference = 'Stop'
$req = [Console]::In.ReadToEnd() | ConvertFrom-Json
$dns = ([string]$req.dnsDomain).Trim().TrimEnd('.')
$dom = ([string]$req.domain).Trim()
$out = [ordered]@{ servers = @(); locatorDc = $null; site = $null; error = $null }
$list = New-Object System.Collections.Generic.List[string]
function Add-Dc([string]$n) { $n = $n.Trim().TrimEnd('.').ToLowerInvariant(); if ($n -and -not $list.Contains($n)) { $list.Add($n) } }
try {
    $nl = & nltest.exe "/dsgetdc:$dom" /ldaponly 2>&1 | Out-String
    if ($nl -match 'DC:\s*\\\\(\S+)') { $dc = $Matches[1]; if ($dc -notmatch '\.' -and $dns) { $dc = "$dc.$dns" }; $out.locatorDc = $dc.ToLowerInvariant(); Add-Dc $dc }
    if ($nl -match 'Our Site Name:\s*(\S+)') { $out.site = $Matches[1] }
} catch { $out.error = "DC locator: $($_.Exception.Message)" }
if ($dns) {
    $names = @()
    if ($out.site) { $names += "_ldap._tcp.$($out.site)._sites.dc._msdcs.$dns" }
    $names += "_ldap._tcp.dc._msdcs.$dns"
    foreach ($q in $names) {
        try {
            Resolve-DnsName -Type SRV -Name $q -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'SRV' } |
                Sort-Object Priority, @{ Expression = { -$_.Weight } } | ForEach-Object { Add-Dc $_.NameTarget }
        } catch { if (-not $list.Count) { $out.error = "DNS SRV $q : $($_.Exception.Message)" } }
    }
}
$out.servers = @($list | Select-Object -First 12)
if ($out.servers.Count) { $out.error = $null } elseif (-not $out.error) { $out.error = "No domain controllers found for $dom / $dns." }
$out | ConvertTo-Json -Compress -Depth 4
