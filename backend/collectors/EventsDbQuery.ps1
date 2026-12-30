<#
  Read-only query helper for the Horizon Events database. Called by the Hub (hhd.eventsdb.reader); never run by hand
  with a password on the command line.

  stdin : { "server", "database", "query", "connect_timeout_s", "command_timeout_s", "username" ("" = Windows integrated, the
            Hub service account), "password" }
  stdout: one line { "rows": [...], "seconds": n } or { "error": "..." }

  The Python side has already passed the query through sqlguard (one SELECT, live event tables, NOLOCK); this checks again.
  ApplicationIntent=ReadOnly, short timeouts, a read-uncommitted transaction that is always rolled back. Encrypt on and the
  server certificate is validated. The password arrives on stdin only and is never written anywhere.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
Add-Type -AssemblyName System.Data

$utf8 = New-Object System.Text.UTF8Encoding($false)
$started = Get-Date
$stdin = New-Object System.IO.StreamReader([Console]::OpenStandardInput(), $utf8)
$req = $stdin.ReadToEnd() | ConvertFrom-Json

function Write-Result($result) {
    $bytes = $utf8.GetBytes(($result | ConvertTo-Json -Depth 4 -Compress))
    $out = [Console]::OpenStandardOutput()
    $out.Write($bytes, 0, $bytes.Length)
    $out.Flush()
}

function Fail([string]$message) {
    Write-Result @{ error = $message }
    exit 2
}

$query = [string]$req.query
if ($query -notmatch '^\s*SELECT\s' -or $query.Contains(';') -or $query.Contains('--') -or $query.Contains('/*')) {
    Fail 'Blocked query: SELECT only'
}

$b = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
$b['Data Source'] = [string]$req.server
$b['Initial Catalog'] = [string]$req.database
$b['ApplicationIntent'] = 'ReadOnly'
$b['Application Name'] = 'Nova Hub (read-only)'
$b['Connect Timeout'] = [Math]::Max(1, [int]$req.connect_timeout_s)
$b['Encrypt'] = $true
$b['TrustServerCertificate'] = $false
$b['Pooling'] = $false
if ([string]$req.username) {
    $b['Integrated Security'] = $false
    $b['User ID'] = [string]$req.username
    $b['Password'] = [string]$req.password
} else {
    $b['Integrated Security'] = $true
}
$req.password = $null

$conn = New-Object System.Data.SqlClient.SqlConnection($b.ConnectionString)
$b.Clear()
try {
    $conn.Open()
} catch {
    Fail ("Events DB connect failed: " + ($_.Exception.GetBaseException().Message -replace '\s+', ' '))
}
$rows = New-Object System.Collections.Generic.List[object]
$tx = $null
try {
    $tx = $conn.BeginTransaction([System.Data.IsolationLevel]::ReadUncommitted)
    $cmd = $conn.CreateCommand()
    $cmd.Transaction = $tx
    $cmd.CommandText = $query
    $cmd.CommandTimeout = [Math]::Max(1, [int]$req.command_timeout_s)
    $reader = $cmd.ExecuteReader()
    try {
        while ($reader.Read()) {
            $row = [ordered]@{}
            for ($i = 0; $i -lt $reader.FieldCount; $i++) {
                $v = $reader.GetValue($i)
                if ($v -is [System.DBNull]) { $v = $null }
                elseif ($v -is [datetime]) { $v = $v.ToString('yyyy-MM-ddTHH:mm:ss.fff') }
                elseif ($v -is [guid]) { $v = $v.ToString() }
                $row[$reader.GetName($i)] = $v
            }
            $rows.Add($row)
        }
    } finally {
        $reader.Close()
    }
} catch {
    Fail ("Events DB query failed: " + ($_.Exception.GetBaseException().Message -replace '\s+', ' '))
} finally {
    if ($tx) { try { $tx.Rollback() } catch { } }
    $conn.Close()
}
Write-Result @{ rows = $rows.ToArray(); seconds = [Math]::Round(((Get-Date) - $started).TotalSeconds, 2) }
