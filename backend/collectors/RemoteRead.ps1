<#
.SYNOPSIS
  Read-only: processes in one Windows session, or the Windows services, on a Horizon desktop VM.
.DESCRIPTION
  Reads {"op":"processes"|"services","computer","user","sessionId","username","password"} as JSON from stdin and writes one
  JSON object to stdout. Uses a WinRM CIM session (Win32_Process, Win32_PerfFormattedData_PerfProc_Process, Win32_Service).
  Never stops, kills or changes anything. The password arrives on stdin only and is never written out.
#>
$ErrorActionPreference = 'Stop'
$req = [Console]::In.ReadToEnd() | ConvertFrom-Json
$Computer = [string]$req.computer
$out = [ordered]@{ ok = $false; status = 'Error'; message = $null; computer = $Computer; rows = @() }
$cim = $null
try {
    if (-not $Computer) { throw 'No machine name for this session.' }
    $opt = New-CimSessionOption -Protocol Wsman
    $p = @{ ComputerName = $Computer; OperationTimeoutSec = 25; SessionOption = $opt; ErrorAction = 'Stop' }
    if ($req.username -and $req.password) {
        $sec = ConvertTo-SecureString ([string]$req.password) -AsPlainText -Force
        $p.Credential = New-Object System.Management.Automation.PSCredential ([string]$req.username, $sec)
        $p.Authentication = 'Negotiate'
    }
    $req.password = $null
    $cim = New-CimSession @p
    switch ([string]$req.op) {
        'processes' {
            $all = @(Get-CimInstance -CimSession $cim -ClassName Win32_Process -Property ProcessId, Name, SessionId, CreationDate, WorkingSetSize, ExecutablePath -ErrorAction Stop)
            $cores = 1
            try { $cores = [int]((Get-CimInstance -CimSession $cim -ClassName Win32_ComputerSystem -Property NumberOfLogicalProcessors).NumberOfLogicalProcessors) } catch { }
            if ($cores -lt 1) { $cores = 1 }
            $sid = $null
            $user = ([string]$req.user)
            if ($user -match '[\\/]') { $user = ($user -split '[\\/]')[-1] }
            if ($user -match '@') { $user = ($user -split '@')[0] }
            # Find the Windows session of this user: the owner of an explorer.exe (or any shell host) process.
            foreach ($e in @($all | Where-Object { $_.Name -in @('explorer.exe', 'sihost.exe', 'rdpclip.exe', 'vmtoolsd.exe') -and $_.SessionId -gt 0 })) {
                try {
                    $o = Invoke-CimMethod -CimSession $cim -InputObject $e -MethodName GetOwner -ErrorAction Stop
                    if ($o.User -and $user -and $o.User -ieq $user) { $sid = [int]$e.SessionId; $out.owner = ('{0}\{1}' -f $o.Domain, $o.User); break }
                } catch { }
            }
            if ($null -eq $sid -and $req.sessionId -ne $null -and "$($req.sessionId)" -match '^\d+$') { $sid = [int]$req.sessionId }
            if ($null -eq $sid) {
                $out.status = 'NoSession'
                $out.message = ('{0} has no Windows session on {1} (no shell process owned by that user).' -f $req.user, $Computer)
                break
            }
            $perf = @{}
            try {
                foreach ($q in @(Get-CimInstance -CimSession $cim -ClassName Win32_PerfFormattedData_PerfProc_Process -Property IDProcess, PercentProcessorTime -ErrorAction Stop)) {
                    $perf[[int]$q.IDProcess] = [double]$q.PercentProcessorTime
                }
            } catch { }
            $rows = @()
            foreach ($x in @($all | Where-Object { $_.SessionId -eq $sid })) {
                $cpu = $null
                if ($perf.ContainsKey([int]$x.ProcessId)) { $cpu = [math]::Round($perf[[int]$x.ProcessId] / $cores, 1) }
                $rows += [ordered]@{
                    processId = [int64]$x.ProcessId; name = [string]$x.Name; cpu = $cpu
                    memoryMb  = [math]::Round(([double]$x.WorkingSetSize) / 1MB, 1)
                    startUtc  = $(if ($x.CreationDate) { ([datetime]$x.CreationDate).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null })
                    user      = $out.owner; path = [string]$x.ExecutablePath; windowsSessionId = $sid
                }
            }
            $out.windowsSessionId = $sid
            $out.rows = $rows
            $out.ok = $true; $out.status = 'Ok'
        }
        'services' {
            $rows = @()
            foreach ($s in @(Get-CimInstance -CimSession $cim -ClassName Win32_Service -Property Name, DisplayName, State, StartMode, StartName, ProcessId -ErrorAction Stop)) {
                $rows += [ordered]@{ name = [string]$s.Name; displayName = [string]$s.DisplayName; state = [string]$s.State; startMode = [string]$s.StartMode
                                     account = [string]$s.StartName; processId = [int64]$s.ProcessId }
            }
            $out.rows = $rows
            $out.ok = $true; $out.status = 'Ok'
        }
        default { throw "Unknown op '$($req.op)'." }
    }
} catch {
    $msg = $_.Exception.Message
    $out.status = if ($msg -match 'access is denied|Access denied|0x80070005|Unauthorized|401') { 'AccessDenied' }
                  elseif ($msg -match 'WinRM|WS-?Management|cannot connect|0x80338|cannot find the computer|network path|timed out|0x803381') { 'Unreachable' }
                  else { 'Error' }
    $out.message = $msg
} finally {
    if ($cim) { Remove-CimSession $cim -ErrorAction SilentlyContinue | Out-Null }
}
$out | ConvertTo-Json -Depth 5 -Compress
