<#
.SYNOPSIS
  Read-only: lists SMB open handles on a file server that reference one FSLogix VHD(X).
.DESCRIPTION
  Reads {"server","share","fileName"} as JSON from stdin, writes one JSON object to stdout.
  Uses Get-SmbOpenFile over a CIM session. Never closes a handle (no Close-SmbOpenFile).
#>
$ErrorActionPreference = 'Stop'
$req = [Console]::In.ReadToEnd() | ConvertFrom-Json
$Server = [string]$req.server
$Share = [string]$req.share
$FileName = [string]$req.fileName
try {
    $cim = New-CimSession -ComputerName $Server -OperationTimeoutSec 20
    try {
        $all = @(Get-SmbOpenFile -CimSession $cim -ErrorAction Stop)
        $hit = @($all | Where-Object { $_.Path -and ($_.Path -like ('*' + [WildcardPattern]::Escape($FileName) + '*')) })
        $rows = @()
        foreach ($h in $hit) {
            $rows += @{
                clientUserName     = [string]$h.ClientUserName
                clientComputerName = [string]$h.ClientComputerName
                clientIp           = [string]$h.ClientIPAddress
                accessMode         = [string]$h.Access
                path               = [string]$h.Path
                fileId             = [string]$h.FileId
            }
        }
        if ($rows.Count -eq 0) {
            @{ status = 'NotFound'; message = ('No open SMB handle on {0} references {1}.' -f $Server, $FileName); server = $Server; share = $Share; fileName = $FileName; rows = @() } | ConvertTo-Json -Depth 5 -Compress
        } else {
            @{ status = 'Ok'; message = ('Found {0} open handle(s). Read-only, handles NOT closed.' -f $rows.Count); server = $Server; share = $Share; fileName = $FileName; rows = $rows } | ConvertTo-Json -Depth 5 -Compress
        }
    } finally { if ($cim) { Remove-CimSession $cim | Out-Null } }
} catch {
    $msg = $_.Exception.Message
    $status = if ($msg -match 'WS-?Management|WinRM|cannot connect|0x80338104') { 'NotWindowsSmb' }
              elseif ($msg -match 'access is denied|Access denied|0x80070005') { 'AccessDenied' }
              else { 'CimFailure' }
    @{ status = $status; message = $msg; server = $Server; share = $Share; fileName = $FileName; rows = @() } | ConvertTo-Json -Depth 5 -Compress
}
