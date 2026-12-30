<#
.SYNOPSIS
  Read-only Active Directory lookups for Nova Hub.
.DESCRIPTION
  Reads one JSON request from stdin and writes one JSON object to stdout.
  Binds with Negotiate as the AD domain's bind account ("credential" on stdin, turned into a PSCredential here and
  never written anywhere). Never writes to AD.
  Request: { "op": "connectivity"|"user"|"groups"|"sams"|"sid"|"sidnames"|"accounts"|"svcaccounts"|"groupmembers"|"mappedmembers", "group": "...", "sids": ["..."], "domain": "...", "sid": "...", "dn": "...",
             "machines": ["..."], "sams": ["..."] }
#>
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.DirectoryServices.Protocols
$req = [Console]::In.ReadToEnd() | ConvertFrom-Json
$Bind = $null
if ($req.PSObject.Properties['credential'] -and $req.credential) {
    $sec = New-Object System.Security.SecureString
    foreach ($ch in ([string]$req.credential.password).ToCharArray()) { $sec.AppendChar($ch) }
    $sec.MakeReadOnly()
    $u = [string]$req.credential.user
    if ([string]$req.credential.domain) { $u = ([string]$req.credential.domain) + '\' + $u }
    $Bind = New-Object System.Management.Automation.PSCredential($u, $sec)
    $req.credential = $null
}

function Open-Ldap([string]$domain) {
    $id = New-Object System.DirectoryServices.Protocols.LdapDirectoryIdentifier($domain, $false, $false)
    $c = New-Object System.DirectoryServices.Protocols.LdapConnection($id)
    $c.AuthType = [System.DirectoryServices.Protocols.AuthType]::Negotiate
    if ($Bind) { $c.Credential = $Bind.GetNetworkCredential() }
    $c.Timeout = [TimeSpan]::FromSeconds(5)
    $c.SessionOptions.ProtocolVersion = 3
    $c.SessionOptions.Signing = $true
    $c.SessionOptions.Sealing = $false
    $c.SessionOptions.ReferralChasing = [System.DirectoryServices.Protocols.ReferralChasingOptions]::None
    $c.Bind()
    return $c
}
function Search($c, $dn, [string]$filter, $scope, [string[]]$attrs) {
    $r = New-Object System.DirectoryServices.Protocols.SearchRequest
    if ($dn) { $r.DistinguishedName = $dn }
    $r.Filter = $filter
    $r.Scope = $scope
    foreach ($a in $attrs) { [void]$r.Attributes.Add($a) }
    return ,($c.SendRequest($r).Entries)
}
$Base = [System.DirectoryServices.Protocols.SearchScope]::Base
$Sub = [System.DirectoryServices.Protocols.SearchScope]::Subtree
function RootDse($c, [string]$attr) {
    $e = Search $c $null '(objectClass=*)' $Base @($attr)
    if ($e.Count -eq 0 -or -not $e[0].Attributes.Contains($attr)) { return $null }
    return [string]$e[0].Attributes[$attr][0]
}
function SidFilter([string]$sid) {
    try {
        $s = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $b = New-Object byte[] $s.BinaryLength
        $s.GetBinaryForm($b, 0)
        return (($b | ForEach-Object { '\' + $_.ToString('x2') }) -join '')
    } catch { return $null }
}
function SearchPaged($c, $dn, [string]$filter, [string[]]$attrs, [int]$max) {
    # Paged subtree search (1000 per page), stops at $max entries. Read-only.
    $r = New-Object System.DirectoryServices.Protocols.SearchRequest($dn, $filter, [System.DirectoryServices.Protocols.SearchScope]::Subtree, $attrs)
    $pc = New-Object System.DirectoryServices.Protocols.PageResultRequestControl(1000)
    [void]$r.Controls.Add($pc)
    $all = New-Object System.Collections.ArrayList
    while ($true) {
        $resp = $c.SendRequest($r)
        foreach ($e in $resp.Entries) { [void]$all.Add($e); if ($all.Count -ge $max) { return ,$all } }
        $prc = $resp.Controls | Where-Object { $_ -is [System.DirectoryServices.Protocols.PageResultResponseControl] } | Select-Object -First 1
        if (-not $prc -or $prc.Cookie.Length -eq 0) { break }
        $pc.Cookie = $prc.Cookie
    }
    return ,$all
}
function Esc([string]$v) { $v.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29').Replace("`0", '\00') }
function Attrs($entry, [string[]]$names) {
    $o = @{}
    foreach ($n in $names) {
        if (-not $entry.Attributes.Contains($n)) { continue }
        $a = $entry.Attributes[$n]
        if ($n -eq 'tokenGroups' -or $n -eq 'objectSid') {
            $vals = @()
            foreach ($raw in $a.GetValues([byte[]])) { try { $vals += (New-Object System.Security.Principal.SecurityIdentifier($raw, 0)).Value } catch { } }
            $o[$n] = $vals
        } else {
            $o[$n] = @($a.GetValues([string]))
        }
    }
    return $o
}
function Label($entry) {
    foreach ($n in 'cn', 'displayName', 'sAMAccountName') {
        if ($entry.Attributes.Contains($n) -and $entry.Attributes[$n].Count -gt 0) { return [string]$entry.Attributes[$n][0] }
    }
    return $null
}
function UserDnBySid($c, [string]$sid) {
    $f = SidFilter $sid
    if (-not $f) { return $null }
    $nc = RootDse $c 'defaultNamingContext'
    if (-not $nc) { return $null }
    $e = Search $c $nc "(&(objectClass=user)(objectSid=$f))" $Sub @('distinguishedName')
    if ($e.Count -eq 0) { return $null }
    return $e[0].DistinguishedName
}
$UserAttrs = @('sAMAccountName', 'userAccountControl', 'msDS-User-Account-Control-Computed', 'lockoutTime', 'pwdLastSet', 'accountExpires',
    'primaryGroupID', 'memberOf', 'tokenGroups', 'objectSid', 'distinguishedName')
$who = if ($Bind) { $Bind.UserName } else { try { [System.Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { '<unknown>' } }
$out = @{ ok = $true; identity = $who }
$c = $null
try {
    $c = Open-Ldap ([string]$req.domain)
    switch ([string]$req.op) {
        'connectivity' {
            $out.dc = RootDse $c 'dnsHostName'
            $out.namingContext = RootDse $c 'defaultNamingContext'
        }
        'user' {
            $out.dc = try { RootDse $c 'dnsHostName' } catch { $null }
            $dn = [string]$req.dn
            if (-not $dn) { $dn = UserDnBySid $c ([string]$req.sid) }
            $out.dn = $dn
            if ($dn) {
                $e = Search $c $dn '(objectClass=user)' $Base $UserAttrs
                if ($e.Count -gt 0) { $out.user = Attrs $e[0] $UserAttrs }
                $comps = @{}
                $nc = RootDse $c 'defaultNamingContext'
                foreach ($m in @($req.machines)) {
                    if (-not $m) { continue }
                    try {
                        $ce = Search $c $nc "(&(objectClass=computer)(sAMAccountName=$(Esc $m)`$))" $Sub @('sAMAccountName', 'dNSHostName', 'operatingSystem', 'userAccountControl', 'pwdLastSet')
                        $comps[$m] = if ($ce.Count -gt 0) { Attrs $ce[0] @('sAMAccountName', 'dNSHostName', 'operatingSystem', 'userAccountControl', 'pwdLastSet') } else { $null }
                    } catch { $comps[$m] = @{ error = $_.Exception.Message } }
                }
                $out.computers = $comps
            }
        }
        'groups' {
            $dn = UserDnBySid $c ([string]$req.sid)
            $groups = @()
            $tokens = @()
            if ($dn) {
                $e = Search $c $dn '(objectClass=user)' $Base $UserAttrs
                if ($e.Count -gt 0) {
                    $u = $e[0]
                    if ($u.Attributes.Contains('memberOf')) {
                        foreach ($g in $u.Attributes['memberOf'].GetValues([string])) {
                            try {
                                $ge = Search $c $g '(objectClass=group)' $Base @('objectSid', 'cn', 'displayName', 'sAMAccountName')
                                if ($ge.Count -eq 0) { continue }
                                $gs = if ($ge[0].Attributes.Contains('objectSid')) { (New-Object System.Security.Principal.SecurityIdentifier([byte[]]$ge[0].Attributes['objectSid'][0], 0)).Value } else { 'DN:' + $g }
                                $lb = Label $ge[0]
                                if (-not $lb -and $g -like 'CN=*') { $lb = $g.Split(',')[0].Substring(3) }
                                $groups += @{ sid = $gs; name = $lb }
                            } catch { }
                        }
                    }
                    $tokens = (Attrs $u @('tokenGroups')).tokenGroups
                }
                $known = @{}
                foreach ($g in $groups) { if ($g.name) { $known[$g.sid] = $true } }
                $nc = RootDse $c 'defaultNamingContext'
                $n = 0
                foreach ($t in @($tokens)) {
                    if ($known.ContainsKey($t) -or $n -ge 120) { continue }
                    $n++
                    try {
                        $f = SidFilter $t
                        $ge = Search $c $nc "(&(objectClass=group)(objectSid=$f))" $Sub @('cn', 'displayName', 'sAMAccountName')
                        if ($ge.Count -gt 0) { $groups += @{ sid = $t; name = (Label $ge[0]) } }
                    } catch { }
                }
            }
            $out.dn = $dn
            $out.memberOf = $groups
            $out.tokenGroups = @($tokens)
        }
        'sams' {
            $nc = RootDse $c 'defaultNamingContext'
            $found = @{}
            $list = @($req.sams | Where-Object { $_ })
            for ($i = 0; $i -lt $list.Count; $i += 40) {
                $chunk = $list[$i..([Math]::Min($i + 39, $list.Count - 1))]
                $f = '(|' + (($chunk | ForEach-Object { "(sAMAccountName=$(Esc $_))" }) -join '') + ')'
                foreach ($e in (Search $c $nc $f $Sub @('sAMAccountName', 'userAccountControl', 'whenChanged'))) {
                    $found[[string]$e.Attributes['sAMAccountName'][0]] = Attrs $e @('sAMAccountName', 'userAccountControl', 'whenChanged')
                }
            }
            $out.found = $found
        }
        'sid' {
            $nc = RootDse $c 'defaultNamingContext'
            $f = SidFilter ([string]$req.sid)
            $out.found = $null
            if ($f) {
                $e = Search $c $nc "(&(objectClass=user)(objectSid=$f))" $Sub @('sAMAccountName', 'userAccountControl', 'whenChanged')
                if ($e.Count -gt 0) { $out.found = Attrs $e[0] @('sAMAccountName', 'userAccountControl', 'whenChanged') }
            }
        }
        'sidnames' {
            # Names for many SIDs (read-only). One bind; objectSid OR'd in batches of "batch" (default 200) per subtree search.
            $nc = RootDse $c 'defaultNamingContext'
            $out.dc = try { RootDse $c 'dnsHostName' } catch { $null }
            $nAttrs = @('sAMAccountName', 'displayName', 'userPrincipalName', 'objectSid')
            $size = 200
            if ($req.PSObject.Properties['batch'] -and [int]$req.batch -gt 0) { $size = [Math]::Min(500, [int]$req.batch) }
            $found = @{}
            $queries = 0
            $list = @($req.sids | Where-Object { $_ } | Select-Object -First 5000)
            for ($i = 0; $i -lt $list.Count; $i += $size) {
                $chunk = $list[$i..([Math]::Min($i + $size - 1, $list.Count - 1))]
                $parts = @($chunk | ForEach-Object { $f = SidFilter $_; if ($f) { "(objectSid=$f)" } })
                if ($parts.Count -eq 0) { continue }
                $queries++
                try {
                    foreach ($e in (Search $c $nc ("(|" + ($parts -join '') + ")") $Sub $nAttrs)) {
                        $a = Attrs $e $nAttrs
                        $sidv = @($a.objectSid)[0]
                        if ($sidv) { $found[[string]$sidv] = @{ sam = [string](@($a.sAMAccountName)[0]); displayName = [string](@($a.displayName)[0]); upn = [string](@($a.userPrincipalName)[0]) } }
                    }
                } catch { }
            }
            $out.found = $found
            $out.queries = $queries
        }
        'accounts' {
            # Account health for many users at once (read-only). Subtree OR search by objectSid in chunks of 40,
            # then a base read per user for the constructed attributes.
            $nc = RootDse $c 'defaultNamingContext'
            $out.dc = try { RootDse $c 'dnsHostName' } catch { $null }
            $acctAttrs = @('sAMAccountName', 'displayName', 'userAccountControl', 'lockoutTime', 'pwdLastSet', 'lastLogonTimestamp', 'badPwdCount',
                'badPasswordTime', 'accountExpires', 'objectSid', 'mail', 'distinguishedName', 'userPrincipalName')
            $calc = @('msDS-User-Account-Control-Computed', 'msDS-UserPasswordExpiryTimeComputed')
            $found = @{}
            $list = @($req.sids | Where-Object { $_ } | Select-Object -First 2000)
            for ($i = 0; $i -lt $list.Count; $i += 40) {
                $chunk = $list[$i..([Math]::Min($i + 39, $list.Count - 1))]
                $parts = @($chunk | ForEach-Object { $f = SidFilter $_; if ($f) { "(objectSid=$f)" } })
                if ($parts.Count -eq 0) { continue }
                try {
                    foreach ($e in (Search $c $nc ("(&(objectClass=user)(|" + ($parts -join '') + "))") $Sub $acctAttrs)) {
                        $a = Attrs $e $acctAttrs
                        try {
                            $be = Search $c $e.DistinguishedName '(objectClass=user)' $Base $calc
                            if ($be.Count -gt 0) { $b = Attrs $be[0] $calc; foreach ($k in $b.Keys) { $a[$k] = $b[$k] } }
                        } catch { }
                        $sidv = @($a.objectSid)[0]
                        if ($sidv) { $found[[string]$sidv] = $a }
                    }
                } catch { }
            }
            $out.found = $found
        }
        'svcaccounts' {
            # Monitored service accounts by sAMAccountName or UPN (read-only search + base read for constructed attributes).
            $nc = RootDse $c 'defaultNamingContext'
            $out.dc = try { RootDse $c 'dnsHostName' } catch { $null }
            $acctAttrs = @('sAMAccountName', 'userPrincipalName', 'displayName', 'userAccountControl', 'lockoutTime', 'pwdLastSet',
                'lastLogonTimestamp', 'badPwdCount', 'badPasswordTime', 'accountExpires', 'distinguishedName', 'mail', 'objectSid')
            $calc = @('msDS-User-Account-Control-Computed', 'msDS-UserPasswordExpiryTimeComputed')
            $found = @{}
            $list = @($req.accounts | Where-Object { $_ } | Select-Object -First 200)
            for ($i = 0; $i -lt $list.Count; $i += 40) {
                $chunk = $list[$i..([Math]::Min($i + 39, $list.Count - 1))]
                $f = '(&(objectClass=user)(|' + (($chunk | ForEach-Object { if ($_ -like '*@*') { "(userPrincipalName=$(Esc $_))" } else { "(sAMAccountName=$(Esc $_))" } }) -join '') + '))'
                foreach ($e in (Search $c $nc $f $Sub $acctAttrs)) {
                    $a = Attrs $e $acctAttrs
                    try {
                        $be = Search $c $e.DistinguishedName '(objectClass=user)' $Base $calc
                        if ($be.Count -gt 0) { $b = Attrs $be[0] $calc; foreach ($k in $b.Keys) { $a[$k] = $b[$k] } }
                    } catch { }
                    $sam = [string](@($a.sAMAccountName)[0]); $upn = [string](@($a.userPrincipalName)[0])
                    foreach ($want in $chunk) { if ($want -ieq $sam -or ($upn -and $want -ieq $upn)) { $found[[string]$want] = $a } }
                }
            }
            $out.found = $found
        }
        'groupmembers' {
            # Entitled AD groups by objectSid: name, direct user members, transitive user members (LDAP_MATCHING_RULE_IN_CHAIN)
            # with their objectSids, foreign security principals in the chain (members from another domain, resolved by the caller in
            # that domain) and the number of nested groups. A SID that is a user here comes back as user = true. Read-only.
            $nc = RootDse $c 'defaultNamingContext'
            $out.dc = try { RootDse $c 'dnsHostName' } catch { $null }
            $max = if ($req.max) { [int]$req.max } else { 50000 }
            $found = @{}
            foreach ($sid in @($req.sids | Where-Object { $_ } | Select-Object -First 2000)) {
                $f = SidFilter ([string]$sid)
                if (-not $f) { continue }
                try {
                    $ge = Search $c $nc "(&(objectClass=group)(objectSid=$f))" $Sub @('cn', 'sAMAccountName', 'distinguishedName')
                    if ($ge.Count -eq 0) {
                        $ue = Search $c $nc "(&(objectCategory=person)(objectClass=user)(objectSid=$f))" $Sub @('sAMAccountName')
                        if ($ue.Count -gt 0) { $found[[string]$sid] = @{ user = $true; sam = [string](@((Attrs $ue[0] @('sAMAccountName')).sAMAccountName)[0]) } }
                        continue
                    }
                    $g = $ge[0]
                    $dn = $g.DistinguishedName
                    $edn = Esc $dn
                    $direct = New-Object System.Collections.ArrayList
                    $res = SearchPaged $c $nc "(&(objectCategory=person)(objectClass=user)(memberOf=$edn))" @('sAMAccountName') $max
                    foreach ($e in $res) { $v = [string](@((Attrs $e @('sAMAccountName')).sAMAccountName)[0]); if ($v) { [void]$direct.Add($v) } }
                    $trans = New-Object System.Collections.ArrayList
                    $tsids = New-Object System.Collections.ArrayList
                    $all = SearchPaged $c $nc "(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=$edn))" @('sAMAccountName', 'objectSid') $max
                    foreach ($e in $all) {
                        $a = Attrs $e @('sAMAccountName', 'objectSid')
                        $v = [string](@($a.sAMAccountName)[0]); if ($v) { [void]$trans.Add($v) }
                        $o = [string](@($a.objectSid)[0]); if ($o) { [void]$tsids.Add($o) }
                    }
                    $foreign = New-Object System.Collections.ArrayList
                    $fsp = SearchPaged $c $nc "(&(objectClass=foreignSecurityPrincipal)(memberOf:1.2.840.113556.1.4.1941:=$edn))" @('cn') 5000
                    foreach ($e in $fsp) { $v = [string](@((Attrs $e @('cn')).cn)[0]); if ($v -like 'S-1-5-21-*') { [void]$foreign.Add($v) } }
                    $ng = SearchPaged $c $nc "(&(objectClass=group)(memberOf:1.2.840.113556.1.4.1941:=$edn))" @('cn') 5000
                    $found[[string]$sid] = @{ name = (Label $g); sam = [string](@((Attrs $g @('sAMAccountName')).sAMAccountName)[0]); dn = $dn
                        direct = @($direct); transitive = @($trans); transitiveSids = @($tsids); foreign = @($foreign); nestedGroups = $ng.Count
                        truncated = ($all.Count -ge $max) }
                } catch { $found[[string]$sid] = @{ error = $_.Exception.Message } }
            }
            $out.found = $found
        }
        'mappedmembers' {
            # Users of one Hub-mapped AD group (sAMAccountName or DN): transitive members (LDAP_MATCHING_RULE_IN_CHAIN), which of them
            # are direct, display name, UPN and userAccountControl (disabled). Read-only, capped at "max" (default 5000).
            $nc = RootDse $c 'defaultNamingContext'
            $out.dc = try { RootDse $c 'dnsHostName' } catch { $null }
            $max = if ($req.max) { [Math]::Min(20000, [int]$req.max) } else { 5000 }
            $g = [string]$req.group
            $dn = $null
            if ($g -match '=' -and $g -match ',') {
                $ge = Search $c $g '(objectClass=group)' $Base @('distinguishedName')
                if ($ge.Count -gt 0) { $dn = $ge[0].DistinguishedName }
            } else {
                $ge = Search $c $nc "(&(objectClass=group)(sAMAccountName=$(Esc $g)))" $Sub @('distinguishedName')
                if ($ge.Count -gt 0) { $dn = $ge[0].DistinguishedName }
            }
            $out.dn = $dn
            $out.members = @()
            $out.truncated = $false
            if ($dn) {
                $edn = Esc $dn
                $mAttrs = @('sAMAccountName', 'displayName', 'userPrincipalName', 'userAccountControl')
                $direct = @{}
                foreach ($e in (SearchPaged $c $nc "(&(objectCategory=person)(objectClass=user)(memberOf=$edn))" @('sAMAccountName') $max)) {
                    $v = [string](@((Attrs $e @('sAMAccountName')).sAMAccountName)[0]); if ($v) { $direct[$v.ToLower()] = $true }
                }
                $all = SearchPaged $c $nc "(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=$edn))" $mAttrs $max
                $rows = New-Object System.Collections.ArrayList
                foreach ($e in $all) {
                    $a = Attrs $e $mAttrs
                    $sam = [string](@($a.sAMAccountName)[0])
                    if (-not $sam) { continue }
                    $uac = 0; [void][int]::TryParse([string](@($a.userAccountControl)[0]), [ref]$uac)
                    [void]$rows.Add(@{ sam = $sam; displayName = [string](@($a.displayName)[0]); upn = [string](@($a.userPrincipalName)[0])
                        direct = $direct.ContainsKey($sam.ToLower()); disabled = (($uac -band 2) -ne 0) })
                }
                $out.members = @($rows)
                $out.truncated = ($all.Count -ge $max)
            }
        }
        default { throw "Unknown op '$($req.op)'." }
    }
} catch {
    $out = @{ ok = $false; identity = $who; errorType = $_.Exception.GetType().Name; error = $_.Exception.Message }
} finally {
    if ($c) { $c.Dispose() }
}
$out | ConvertTo-Json -Depth 8 -Compress
