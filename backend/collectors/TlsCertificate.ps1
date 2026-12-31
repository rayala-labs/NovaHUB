# Settings > Certificate helper, run by the Hub (as its service account) through hhd/pwsh.py.
# Request (JSON on stdin, never on the command line):
#   {action:"list", store}                          server-auth certificates with a private key in the store
#   {action:"inspect", source:"store", thumbprint, store}
#   {action:"inspect", source:"pfx", pfx, password} pfx = base64; checked in memory only
#   {action:"stage", pfx, password, thumbprint, outDir}  PFX -> outDir\hub-cert.pem + hub-key.pem (private ACL)
# The password is only used to open the PFX in memory. It is never written, logged or returned.
$ErrorActionPreference = "Stop"
$out = $null
$req = $null
try {
  $req = [Console]::In.ReadToEnd() | ConvertFrom-Json
  . (Join-Path $PSScriptRoot "..\..\deploy\NovaHub.Tls.ps1")
  $store = if ($req.store) { "$($req.store)" } else { "Cert:\LocalMachine\My" }
  switch ("$($req.action)") {
    "list" {
      $out = @{ certificates = @(Get-HubStoreServerCertificates $store | ForEach-Object { Get-HubCertInfo $_ }) }
    }
    "inspect" {
      if ($req.source -eq "store") {
        $c = Get-HubCertificate "$($req.thumbprint)" $store
        $out = @{ certificate = (Get-HubCertInfo $c -Chain) }
      }
      elseif ($req.source -eq "pfx") {
        $p = Import-HubPfx ([Convert]::FromBase64String("$($req.pfx)")) "$($req.password)"
        try { $out = @{ certificate = (Get-HubCertInfo $p.Leaf -Extra $p.Extra -Chain -KeyCheck) } } finally { $p.Leaf.Reset() }
      }
      else { throw "Unknown source." }
    }
    "stage" {
      $p = Import-HubPfx ([Convert]::FromBase64String("$($req.pfx)")) "$($req.password)"
      try {
        if ($p.Leaf.Thumbprint -ne "$($req.thumbprint)".ToUpperInvariant()) { throw "The PFX file changed since it was checked." }
        $r = Export-HubTlsPem $p.Leaf "$($req.outDir)" $p.Extra
        $out = @{ staged = $true; thumbprint = $r.Thumbprint }
      }
      finally { $p.Leaf.Reset() }
    }
    default { throw "Unknown action." }
  }
}
catch { $out = @{ error = ($_.Exception.Message -replace '\s+', ' ').Trim() } }
finally { if ($req) { foreach ($k in @("password", "pfx")) { if ($req.PSObject.Properties[$k]) { $req.$k = $null } } } }
Write-Output ($out | ConvertTo-Json -Compress -Depth 6)
