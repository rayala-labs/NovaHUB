[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$RockyIso,
  [Parameter(Mandatory = $true)][string]$HubPayload,
  [Parameter(Mandatory = $true)][string]$OutputDirectory,
  [Parameter(Mandatory = $true)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
  [string]$Python = "python",
  [ValidatePattern('^[a-z0-9][a-z0-9-]{0,62}$')][string]$BuildVmName = "nova-hub-build"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

& (Join-Path $PSScriptRoot "Validate-NovaHubAppliance.ps1") -RockyIso $RockyIso -HubPayload $HubPayload -OutputFormat ovf

if (Test-Path -LiteralPath $OutputDirectory) {
  throw "The output folder already exists. No image was built."
}

# Merge gitignored local allowlist into a TEMP file for Packer — never rewrite tracked approved-sources.json.
$approvedPath = Join-Path $PSScriptRoot "approved-sources.json"
$approvedLocal = Join-Path $PSScriptRoot "approved-sources.local.json"
$approvedForPacker = $approvedPath
$approvedTemp = $null
if (Test-Path -LiteralPath $approvedLocal -PathType Leaf) {
  $main = Get-Content -LiteralPath $approvedPath -Raw | ConvertFrom-Json
  $local = Get-Content -LiteralPath $approvedLocal -Raw | ConvertFrom-Json
  $main.approvedVsphereServers = @(
    @($main.approvedVsphereServers | ForEach-Object { "$_" }) +
    @($local.approvedVsphereServers | ForEach-Object { "$_" })
  ) | Where-Object { $_ -and $_.Trim() } | Select-Object -Unique
  $main.proposedVsphereServers = @(
    @($main.proposedVsphereServers | ForEach-Object { "$_" }) +
    @($local.proposedVsphereServers | ForEach-Object { "$_" })
  ) | Where-Object { $_ -and $_.Trim() } | Select-Object -Unique
  $approvedTemp = Join-Path ([IO.Path]::GetTempPath()) ("nova-hub-approved-sources-" + [guid]::NewGuid().ToString("n") + ".json")
  [IO.File]::WriteAllText($approvedTemp, ($main | ConvertTo-Json -Depth 6))
  $approvedForPacker = $approvedTemp
}

try {
  $template = Join-Path $PSScriptRoot "packer\nova-hub-rocky10.pkr.hcl"
  $payloadHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $HubPayload).Hash.ToLowerInvariant()
  $packerArgs = @(
    "-var", "rocky_iso=$RockyIso",
    "-var", "hub_payload=$HubPayload",
    "-var", "hub_payload_sha256=$payloadHash",
    "-var", "output_directory=$OutputDirectory",
    "-var", "vm_name=$BuildVmName",
    "-var", "approved_sources_file=$approvedForPacker"
  )

  & packer validate @packerArgs $template
  if ($LASTEXITCODE) { throw "Packer rejected the appliance template. No image was built." }

  & packer build -on-error=cleanup @packerArgs $template
  if ($LASTEXITCODE) { throw "The appliance build failed." }

  $ovf = @(Get-ChildItem -LiteralPath $OutputDirectory -Filter "*.ovf" -File)
  if ($ovf.Count -ne 1) { throw "Expected exactly one exported OVF in $OutputDirectory." }
  # Packer exports whenever the VM powers off, including after an aborted install (empty disks).
  $osDisk = @(Get-ChildItem -LiteralPath $OutputDirectory -Filter "*-disk-0.vmdk" -File)
  if ($osDisk.Count -ne 1 -or $osDisk[0].Length -lt 300MB) {
    Rename-Item -LiteralPath $OutputDirectory -NewName ((Split-Path -Leaf $OutputDirectory) + "-FAILED")
    throw "The exported OS disk is too small; the Rocky install did not complete. Do not distribute this export."
  }
  $backend = Join-Path $PSScriptRoot "..\..\backend"
  $previous = $env:PYTHONPATH
  try {
    $env:PYTHONPATH = (Resolve-Path -LiteralPath $backend).Path
    & $Python -m hhd.appliance.ovf_descriptor --ovf $ovf[0].FullName --version $Version
    if ($LASTEXITCODE) { throw "The OVF properties could not be added. Do not distribute this export." }
    $ova = Join-Path $OutputDirectory ("nova-hub-$Version.ova")
    & $Python -m hhd.appliance.ova --ovf $ovf[0].FullName --out $ova
    if ($LASTEXITCODE) { throw "The OVA could not be written. Do not distribute this export." }
  } finally {
    $env:PYTHONPATH = $previous
  }

  Write-Host "Nova Hub appliance exported to $OutputDirectory (payload SHA-256 $payloadHash)." -ForegroundColor Green
}
finally {
  if ($approvedTemp -and (Test-Path -LiteralPath $approvedTemp)) {
    Remove-Item -LiteralPath $approvedTemp -Force -ErrorAction SilentlyContinue
  }
}
