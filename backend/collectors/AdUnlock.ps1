<#
.SYNOPSIS
  Unlocks one locked-out AD user account, bound as the Help Desk admin.
.DESCRIPTION
  Reads {"domain","sid","credential":{"user","domain","password"}} as JSON from stdin, writes one JSON object to stdout.
  Binds with Negotiate (signed and sealed) as the admin, sets lockoutTime to 0 on the user found by objectSid, then re-reads
  lockoutTime and msDS-User-Account-Control-Computed on the same domain controller. The password is turned into a
  PSCredential and never written anywhere. AD decides whether the admin may unlock the account.
#>
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.DirectoryServices.Protocols
$req = [Console]::In.ReadToEnd() | ConvertFrom-Json
$sec = New-Object System.Security.SecureString
foreach ($ch in ([string]$req.credential.password).ToCharArray()) { $sec.AppendChar($ch) }
$sec.MakeReadOnly()
$u = [string]$req.credential.user
if ([string]$req.credential.domain) { $u = ([string]$req.credential.domain) + '\' + $u }
$Bind = New-Object System.Management.Automation.PSCredential($u, $sec)
$req.credential = $null
$Base = [System.DirectoryServices.Protocols.SearchScope]::Base
$Sub = [System.DirectoryServices.Protocols.SearchScope]::Subtree

function Search($c, $dn, [string]$filter, $scope, [string[]]$attrs) {
    $r = New-Object System.DirectoryServices.Protocols.SearchRequest
    if ($dn) { $r.DistinguishedName = $dn }
    $r.Filter = $filter
    $r.Scope = $scope
    foreach ($a in $attrs) { [void]$r.Attributes.Add($a) }
    return ,($c.SendRequest($r).Entries)
}
function First($e, [string]$n) { if ($e.Attributes.Contains($n) -and $e.Attributes[$n].Count -gt 0) { return [string]$e.Attributes[$n][0] } return $null }

$out = @{ ok = $false; identity = $Bind.UserName }
$c = $null
try {
    $s = New-Object System.Security.Principal.SecurityIdentifier([string]$req.sid)
    $b = New-Object byte[] $s.BinaryLength
    $s.GetBinaryForm($b, 0)
    $f = ($b | ForEach-Object { '\' + $_.ToString('x2') }) -join ''
    $id = New-Object System.DirectoryServices.Protocols.LdapDirectoryIdentifier([string]$req.domain, $false, $false)
    $c = New-Object System.DirectoryServices.Protocols.LdapConnection($id)
    $c.AuthType = [System.DirectoryServices.Protocols.AuthType]::Negotiate
    $c.Credential = $Bind.GetNetworkCredential()
    $c.Timeout = [TimeSpan]::FromSeconds(10)
    $c.SessionOptions.ProtocolVersion = 3
    $c.SessionOptions.Signing = $true
    $c.SessionOptions.Sealing = $true
    $c.SessionOptions.ReferralChasing = [System.DirectoryServices.Protocols.ReferralChasingOptions]::None
    $c.Bind()
    $root = Search $c $null '(objectClass=*)' $Base @('defaultNamingContext', 'dnsHostName')
    $nc = First $root[0] 'defaultNamingContext'
    $out.dc = First $root[0] 'dnsHostName'
    $e = Search $c $nc "(&(objectClass=user)(objectSid=$f))" $Sub @('distinguishedName')
    if ($e.Count -eq 0) { throw 'User not found in AD.' }
    $dn = $e[0].DistinguishedName
    $out.dn = $dn
    $m = New-Object System.DirectoryServices.Protocols.ModifyRequest($dn, [System.DirectoryServices.Protocols.DirectoryAttributeOperation]::Replace, 'lockoutTime', '0')
    [void]$c.SendRequest($m)
    $after = Search $c $dn '(objectClass=*)' $Base @('lockoutTime', 'msDS-User-Account-Control-Computed')
    $calc = First $after[0] 'msDS-User-Account-Control-Computed'
    $lt = First $after[0] 'lockoutTime'
    $out.locked = if ($calc) { (([int64]$calc) -band 0x10) -ne 0 } else { [int64]($lt -as [int64]) -gt 0 }
    $out.ok = $true
} catch {
    $msg = $_.Exception.Message
    if ($_.Exception.InnerException) { $msg = $_.Exception.InnerException.Message }
    $out = @{ ok = $false; identity = $Bind.UserName; errorType = $_.Exception.GetType().Name; error = $msg }
} finally {
    if ($c) { $c.Dispose() }
}
$out | ConvertTo-Json -Depth 4 -Compress
