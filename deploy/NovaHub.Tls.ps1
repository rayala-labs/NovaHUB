<#
.SYNOPSIS
  TLS helpers for the Nova Hub installer (dot-source this file). Windows PowerShell 5.1 compatible.

.DESCRIPTION
  The Hub's HTTPS listener (uvicorn) reads a PEM certificate and a PEM private key. These helpers take a certificate
  from Cert:\LocalMachine\My (by thumbprint) or create a self-signed one there, and write:
    <OutDir>\hub-cert.pem   leaf certificate followed by any intermediate CA certificates (no root)
    <OutDir>\hub-key.pem    RSA private key (PKCS#1). The file gets an explicit ACL (SYSTEM and Administrators only)
                            before any key bytes are written; the installer then grants the service account Read.
  The private key never goes through the console, a log or a temp file. Only RSA keys are supported.
#>

function ConvertTo-HubDerLength([int]$n) {
  if ($n -lt 0x80) { return , [byte[]]@([byte]$n) }
  $b = New-Object System.Collections.Generic.List[byte]
  while ($n -gt 0) { $b.Insert(0, [byte]($n -band 0xFF)); $n = $n -shr 8 }
  return , [byte[]](@([byte](0x80 -bor $b.Count)) + $b.ToArray())
}

function ConvertTo-HubDerInteger([byte[]]$bigEndian) {
  # Unsigned big-endian magnitude -> DER INTEGER (strip leading zeros, keep the value positive).
  $i = 0
  while ($i -lt ($bigEndian.Length - 1) -and $bigEndian[$i] -eq 0) { $i++ }
  $v = [byte[]]$bigEndian[$i..($bigEndian.Length - 1)]
  if ($v[0] -band 0x80) { $v = [byte[]](@([byte]0) + $v) }
  return , [byte[]](@([byte]0x02) + (ConvertTo-HubDerLength $v.Length) + $v)
}

function ConvertTo-HubPkcs1([System.Security.Cryptography.RSAParameters]$p) {
  $body = New-Object System.Collections.Generic.List[byte]
  $body.AddRange([byte[]](ConvertTo-HubDerInteger ([byte[]]@(0))))
  foreach ($part in @($p.Modulus, $p.Exponent, $p.D, $p.P, $p.Q, $p.DP, $p.DQ, $p.InverseQ)) {
    if ($null -eq $part) { throw "The RSA key has a missing component; cannot export it." }
    $body.AddRange([byte[]](ConvertTo-HubDerInteger $part))
  }
  return , [byte[]](@([byte]0x30) + (ConvertTo-HubDerLength $body.Count) + $body.ToArray())
}

function ConvertTo-HubPem([string]$label, [byte[]]$der) {
  $b64 = [Convert]::ToBase64String($der)
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.Append("-----BEGIN $label-----`n")
  for ($i = 0; $i -lt $b64.Length; $i += 64) { [void]$sb.Append($b64.Substring($i, [Math]::Min(64, $b64.Length - $i))).Append("`n") }
  [void]$sb.Append("-----END $label-----`n")
  return $sb.ToString()
}

function Get-HubRsaParameters([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate) {
  if (-not $Certificate.HasPrivateKey) { throw "Certificate $($Certificate.Thumbprint) has no private key on this machine." }
  $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
  if ($null -eq $rsa) { throw "Certificate $($Certificate.Thumbprint) does not have an RSA key (ECDSA is not supported by this installer)." }
  try { return $rsa.ExportParameters($true) }
  catch {
    # Keys marked 'exportable' (not 'plaintext exportable') only leave the store encrypted: round-trip through an in-memory
    # PFX protected by a random one-time password, then read the parameters from that ephemeral copy.
    $pw = [Guid]::NewGuid().ToString("N") + [Guid]::NewGuid().ToString("N")
    try { $pfx = $Certificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $pw) }
    catch { throw "The private key of $($Certificate.Thumbprint) is not exportable. Re-import the certificate with an exportable key, or pass -TlsCertPem/-TlsKeyPem." }
    $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags](4 -bor 32)   # Exportable | EphemeralKeySet
    $tmp = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$pfx, $pw, $flags)
    try { return ([System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($tmp)).ExportParameters($true) }
    finally { $tmp.Reset(); [Array]::Clear($pfx, 0, $pfx.Length) }
  }
}

function Get-HubCertificate([string]$Thumbprint, [string]$StorePath = "Cert:\LocalMachine\My") {
  $t = ($Thumbprint -replace "[^0-9A-Fa-f]", "").ToUpperInvariant()
  if ($t.Length -ne 40) { throw "'$Thumbprint' is not a certificate thumbprint (40 hex characters)." }
  $c = Get-Item -LiteralPath (Join-Path $StorePath $t) -ErrorAction SilentlyContinue
  if (-not $c) { throw "No certificate with thumbprint $t in $StorePath." }
  if ($c.NotAfter -lt (Get-Date)) { throw "Certificate $t expired on $($c.NotAfter)." }
  return $c
}

function New-HubSelfSignedCertificate([string[]]$DnsName, [string]$StorePath = "Cert:\LocalMachine\My", [int]$Years = 2) {
  if (-not $DnsName -or $DnsName.Count -eq 0) {
    $DnsName = @($env:COMPUTERNAME)
    try { $fqdn = [System.Net.Dns]::GetHostEntry("").HostName; if ($fqdn -and $DnsName -notcontains $fqdn) { $DnsName += $fqdn } } catch { }
    $DnsName += "localhost"
  }
  return New-SelfSignedCertificate -DnsName $DnsName -CertStoreLocation $StorePath -FriendlyName "Nova Hub (self-signed)" `
    -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears($Years) `
    -KeyUsage DigitalSignature, KeyEncipherment -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.1")
}

function New-HubPrivateFile([string]$Path) {
  # Empty file with inheritance removed: only SYSTEM and Administrators (and the creator, for the write that follows).
  if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
  [IO.File]::WriteAllBytes($Path, [byte[]]@())
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $argv = @($Path, "/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F", "${me}:F", "/Q")
  if (Get-Command Invoke-HubNative -ErrorAction SilentlyContinue) { [void](Invoke-HubNative "icacls.exe" $argv "icacls $Path") }
  else { $o = & icacls.exe @argv 2>&1; if ($LASTEXITCODE -ne 0) { throw "icacls $Path failed: $o" } }
}

function Export-HubTlsPem([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate, [string]$OutDir,
  [System.Security.Cryptography.X509Certificates.X509Certificate2Collection]$Extra = $null) {
  # $Extra: intermediates that came with a PFX (not in any store), so they still end up in hub-cert.pem.
  if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
  $certPath = Join-Path $OutDir "hub-cert.pem"
  $keyPath = Join-Path $OutDir "hub-key.pem"
  $pem = ConvertTo-HubPem "CERTIFICATE" $Certificate.RawData
  $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
  $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
  if ($Extra) { [void]$chain.ChainPolicy.ExtraStore.AddRange($Extra) }
  [void]$chain.Build($Certificate)
  foreach ($el in $chain.ChainElements) {
    $c = $el.Certificate
    if ($c.Thumbprint -eq $Certificate.Thumbprint -or $c.Subject -eq $c.Issuer) { continue }   # skip the leaf and self-signed roots
    $pem += ConvertTo-HubPem "CERTIFICATE" $c.RawData
  }
  $utf8 = New-Object Text.UTF8Encoding($false)
  [IO.File]::WriteAllText($certPath, $pem, $utf8)

  $p = Get-HubRsaParameters $Certificate
  $der = $null; $keyPem = $null
  try {
    $der = ConvertTo-HubPkcs1 $p
    $keyPem = ConvertTo-HubPem "RSA PRIVATE KEY" $der
    New-HubPrivateFile $keyPath
    [IO.File]::WriteAllText($keyPath, $keyPem, $utf8)
  }
  finally {
    if ($der) { [Array]::Clear($der, 0, $der.Length) }
    foreach ($a in @($p.D, $p.P, $p.Q, $p.DP, $p.DQ, $p.InverseQ)) { if ($a) { [Array]::Clear($a, 0, $a.Length) } }
    $keyPem = $null
  }
  return @{ Cert = $certPath; Key = $keyPath; Thumbprint = $Certificate.Thumbprint; NotAfter = $Certificate.NotAfter; Subject = $Certificate.Subject }
}

# --- certificate details and checks (Settings > Certificate and deploy\Set-NovaHubCertificate.ps1) -------------
$Script:HubServerAuthOid = "1.3.6.1.5.5.7.3.1"

function Get-HubCertSans([System.Security.Cryptography.X509Certificates.X509Certificate2]$c) {
  # Subject Alternative Names as "DNS:name" / "IP:address", read from the extension's DER (Format() is localized).
  $out = New-Object System.Collections.Generic.List[string]
  $ext = $c.Extensions | Where-Object { $_.Oid.Value -eq "2.5.29.17" } | Select-Object -First 1
  if (-not $ext) { return $out.ToArray() }
  $b = $ext.RawData
  $i = 0
  function Read-Len([byte[]]$b, [ref]$i) {
    $n = [int]$b[$i.Value]; $i.Value++
    if ($n -band 0x80) { $k = $n -band 0x7F; $n = 0; for ($j = 0; $j -lt $k; $j++) { $n = ($n -shl 8) -bor $b[$i.Value]; $i.Value++ } }
    return $n
  }
  if ($b[0] -ne 0x30) { return $out.ToArray() }
  $i = 1; $len = Read-Len $b ([ref]$i); $end = $i + $len
  while ($i -lt $end) {
    $tag = $b[$i]; $i++
    $n = Read-Len $b ([ref]$i)
    if ($tag -eq 0x82) { $out.Add("DNS:" + [Text.Encoding]::ASCII.GetString($b, $i, $n)) }
    elseif ($tag -eq 0x87 -and ($n -eq 4 -or $n -eq 16)) { $out.Add("IP:" + ([Net.IPAddress]::new([byte[]]$b[$i..($i + $n - 1)])).ToString()) }
    $i += $n
  }
  return $out.ToArray()
}

function Test-HubServerAuth([System.Security.Cryptography.X509Certificates.X509Certificate2]$c) {
  foreach ($e in $c.Extensions) {
    if ($e -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
      foreach ($u in $e.EnhancedKeyUsages) { if ($u.Value -eq $Script:HubServerAuthOid) { return $true } }
    }
  }
  return $false
}

function Test-HubKeyMatches([System.Security.Cryptography.X509Certificates.X509Certificate2]$c) {
  # Sign with the private key, verify with the certificate's public key.
  try {
    $priv = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($c)
    $pub = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($c)
    if (-not $priv -or -not $pub) { return $false }
    $data = [Text.Encoding]::ASCII.GetBytes("nova-hub-key-check")
    $h = [System.Security.Cryptography.HashAlgorithmName]::SHA256
    $pad = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
    return $pub.VerifyData($data, $priv.SignData($data, $h, $pad), $h, $pad)
  }
  catch { return $false }
}

function Get-HubCertInfo([System.Security.Cryptography.X509Certificates.X509Certificate2]$c,
  [System.Security.Cryptography.X509Certificates.X509Certificate2Collection]$Extra = $null, [switch]$Chain, [switch]$KeyCheck) {
  $alg = switch ($c.PublicKey.Oid.Value) { "1.2.840.113549.1.1.1" { "RSA" } "1.2.840.10045.2.1" { "ECDSA" } default { $c.PublicKey.Oid.FriendlyName } }
  $i = [ordered]@{
    subject = $c.Subject; issuer = $c.Issuer; sans = @(Get-HubCertSans $c); friendlyName = $c.FriendlyName
    notBefore = $c.NotBefore.ToUniversalTime().ToString("o"); notAfter = $c.NotAfter.ToUniversalTime().ToString("o")
    thumbprint = $c.Thumbprint; hasPrivateKey = [bool]$c.HasPrivateKey; keyAlgorithm = "$alg"; serverAuth = (Test-HubServerAuth $c)
    selfSigned = [Linq.Enumerable]::SequenceEqual([byte[]]$c.IssuerName.RawData, [byte[]]$c.SubjectName.RawData)
  }
  if ($KeyCheck) { $i.keyMatches = [bool]($c.HasPrivateKey -and (Test-HubKeyMatches $c)) }
  if ($Chain) {
    $ch = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $ch.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    if ($Extra) { [void]$ch.ChainPolicy.ExtraStore.AddRange($Extra) }
    $i.chainTrusted = [bool]$ch.Build($c)
    $i.chainStatus = @($ch.ChainStatus | ForEach-Object { "$($_.Status)" } | Select-Object -Unique)
    $i.chainLength = $ch.ChainElements.Count
    $ch.Reset()
  }
  return $i
}

function Test-HubSanName([string[]]$Sans, [string]$Name) {
  if (-not $Name) { return $false }
  $n = $Name.Trim().TrimEnd(".").ToLowerInvariant()
  foreach ($s in $Sans) {
    if ($s -like "IP:*") { if ($s.Substring(3) -eq $n) { return $true }; continue }
    $d = ($s -replace "^DNS:", "").ToLowerInvariant()
    if ($d -eq $n) { return $true }
    if ($d.StartsWith("*.") -and $n.Contains(".")) {
      $first, $rest = $n.Split(".", 2)
      if ($first -and $rest -eq $d.Substring(2)) { return $true }
    }
  }
  return $false
}

function Get-HubHostNames {
  $short = $env:COMPUTERNAME
  $fqdn = $short
  try { $h = [System.Net.Dns]::GetHostEntry("").HostName; if ($h) { $fqdn = $h } } catch { }
  return [pscustomobject]@{ Host = $short; Fqdn = $fqdn }
}

function Get-HubCertChecks($Info, [string]$HostName, [string]$Fqdn, [datetime]$Now = [datetime]::UtcNow, [int]$WarnDays = 30) {
  # Same rules as backend/hhd/tlscert.py evaluate(): error = can't apply, warn = shown, applies anyway.
  $checks = New-Object System.Collections.Generic.List[object]
  function Add-Check($id, $label, $level, $detail) { $checks.Add([pscustomobject]@{ Id = $id; Label = $label; Level = $level; Detail = $detail }) }
  $sans = @($Info.sans)
  $fq = Test-HubSanName $sans $Fqdn
  $hn = Test-HubSanName $sans $HostName
  Add-Check "fqdn" "FQDN" $(if ($fq) { "ok" } elseif ($hn) { "warn" } else { "error" }) $Fqdn
  if ($HostName -and $HostName -ne $Fqdn) { Add-Check "host" "Host name" $(if ($hn) { "ok" } else { "warn" }) $HostName }
  $nb = [datetime]::Parse($Info.notBefore, $null, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
  $na = [datetime]::Parse($Info.notAfter, $null, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
  $days = [int][Math]::Floor(($na - $Now).TotalDays)
  $lvl = if ($na -le $Now -or $nb -gt $Now) { "error" } elseif ($days -lt $WarnDays) { "warn" } else { "ok" }
  Add-Check "expiry" "Expires" $lvl "$($na.ToString('yyyy-MM-dd')) ($days d)"
  $klvl = if (-not $Info.hasPrivateKey) { "error" } elseif ($Info.keyAlgorithm -ne "RSA") { "error" } elseif ($Info.Contains("keyMatches") -and -not $Info.keyMatches) { "error" } else { "ok" }
  Add-Check "key" "Private key" $klvl $(if (-not $Info.hasPrivateKey) { "missing" } elseif ($Info.keyAlgorithm -ne "RSA") { "$($Info.keyAlgorithm) (RSA required)" } elseif ($Info.Contains("keyMatches") -and -not $Info.keyMatches) { "does not match" } else { "RSA" })
  Add-Check "eku" "Server Authentication" $(if ($Info.serverAuth) { "ok" } else { "error" }) $(if ($Info.serverAuth) { "yes" } else { "missing" })
  if ($Info.Contains("chainTrusted")) {
    Add-Check "chain" "Chain" $(if ($Info.chainTrusted) { "ok" } else { "warn" }) $(if ($Info.chainTrusted) { "trusted" } else { "untrusted: $(@($Info.chainStatus) -join ', ')" })
  }
  return , $checks.ToArray()
}

function Import-HubPfx([byte[]]$Bytes, $Password) {
  # In memory only (EphemeralKeySet): nothing is added to a certificate store or the user's key folder.
  # $Password: string or SecureString. Returns @{ Leaf; Extra } (Extra = the other certificates in the file).
  $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags](4 -bor 32)   # Exportable | EphemeralKeySet
  $col = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
  try {
    if ($Password -is [Security.SecureString]) {
      $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
      try { $col.Import($Bytes, [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr), $flags) }
      finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }
    else { $col.Import($Bytes, [string]$Password, $flags) }
  }
  catch { throw "Wrong password, or not a PFX file." }
  $leaf = @($col | Where-Object { $_.HasPrivateKey }) | Select-Object -First 1
  if (-not $leaf) { throw "The PFX file has no private key." }
  $extra = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
  foreach ($c in $col) { if ($c.Thumbprint -ne $leaf.Thumbprint) { [void]$extra.Add($c) } }
  return @{ Leaf = $leaf; Extra = $extra }
}

function Get-HubStoreServerCertificates([string]$StorePath = "Cert:\LocalMachine\My") {
  # Candidates for the Hub: private key present, Server Authentication EKU, currently valid.
  $now = Get-Date
  return @(Get-ChildItem -LiteralPath $StorePath -ErrorAction Stop | Where-Object {
      $_ -is [System.Security.Cryptography.X509Certificates.X509Certificate2] -and $_.HasPrivateKey -and $_.NotAfter -gt $now -and $_.NotBefore -le $now -and (Test-HubServerAuth $_)
    } | Sort-Object NotAfter -Descending)
}
