<#
  Certificate-authenticated push target. Reads the client certificate from Cert:\<store>\My by thumbprint and either returns its public
  DER (mode "der") or signs bytes with its private key (mode "sign", RSA-SHA256 PKCS#1 v1.5, for the RS256 client assertion).
  The private key never leaves the certificate store.

  stdin : { "mode": "der" | "sign", "thumbprint": "<40 hex>", "store": "LocalMachine" | "CurrentUser", "data": "<base64>" }
  stdout: one line { "der": "<base64>" } | { "signature": "<base64>" } | { "error": "..." }
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$utf8 = New-Object System.Text.UTF8Encoding($false)
$stdin = New-Object System.IO.StreamReader([Console]::OpenStandardInput(), $utf8)
$req = $stdin.ReadToEnd() | ConvertFrom-Json

function Write-Result($result) {
    $bytes = $utf8.GetBytes(($result | ConvertTo-Json -Compress))
    $out = [Console]::OpenStandardOutput()
    $out.Write($bytes, 0, $bytes.Length)
    $out.Flush()
}
function Fail([string]$message) { Write-Result @{ error = $message }; exit 2 }

$store = [string]$req.store
if ($store -notin @('LocalMachine', 'CurrentUser')) { Fail 'store must be LocalMachine or CurrentUser' }
$thumb = ([string]$req.thumbprint).ToUpperInvariant()
if ($thumb -notmatch '^[0-9A-F]{40}$') { Fail 'thumbprint must be 40 hex characters' }
$cert = Get-ChildItem "Cert:\$store\My" -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $thumb } | Select-Object -First 1
if (-not $cert) { Fail "Certificate $thumb not found in Cert:\$store\My" }

if ([string]$req.mode -eq 'der') {
    Write-Result @{ der = [Convert]::ToBase64String($cert.RawData) }
    exit 0
}
if ([string]$req.mode -ne 'sign') { Fail 'mode must be der or sign' }
try {
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
} catch {
    Fail ("The private key can't be read by this account: " + ($_.Exception.GetBaseException().Message -replace '\s+', ' '))
}
if (-not $rsa) { Fail "No RSA private key the Hub service can use on $thumb" }
try {
    $sig = $rsa.SignData([Convert]::FromBase64String([string]$req.data), [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    Write-Result @{ signature = [Convert]::ToBase64String($sig) }
} catch {
    Fail ("Signing failed: " + ($_.Exception.GetBaseException().Message -replace '\s+', ' '))
}
