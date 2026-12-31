# Shared by Backup-NovaHub.ps1 and Restore-NovaHub.ps1. The passphrase is passed to Python on stdin only.
function Get-HubDataDir([string]$InstallDir, [string]$Default) {
    $state = Join-Path $InstallDir 'install.json'
    if (Test-Path -LiteralPath $state) { try { $j = Get-Content -LiteralPath $state -Raw | ConvertFrom-Json; if ($j.DataDir) { return $j.DataDir } } catch { } }
    return $Default
}

function Read-HubPassphrase([switch]$Confirm) {
    if ([Console]::IsInputRedirected) { $p = [Console]::In.ReadLine(); if (-not $p) { throw 'No passphrase on stdin.' }; return $p }
    $s = Read-Host -AsSecureString 'Backup passphrase'
    $p = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))
    if ($Confirm) {
        $s2 = Read-Host -AsSecureString 'Confirm passphrase'
        $p2 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s2))
        if ($p -cne $p2) { throw "The passphrases don't match." }
    }
    if ($p.Length -lt 12) { throw 'The passphrase needs at least 12 characters.' }
    return $p
}

function Invoke-HubPython([string]$InstallDir, [string]$DataDir, [string[]]$HubArgs, [string]$Passphrase) {
    $exe = Join-Path $InstallDir 'venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $exe)) { throw "Not found: $exe (use -InstallDir)." }
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = (@('-m', 'hhd') + $HubArgs | ForEach-Object { '"' + ($_ -replace '"', '\"') + '"' }) -join ' '
    $psi.WorkingDirectory = Join-Path $InstallDir 'app'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.EnvironmentVariables['HHD_SERVICE'] = '1'
    $psi.EnvironmentVariables['HHD_CONFIG'] = Join-Path $DataDir 'appsettings.Local.json'
    $psi.EnvironmentVariables['HelpDesk__DataDirectory'] = Join-Path $DataDir 'data'
    $tls = Join-Path $DataDir 'tls'
    if (Test-Path -LiteralPath (Join-Path $tls 'hub-cert.pem')) {
        $psi.EnvironmentVariables['HHD_TLS_CERT'] = Join-Path $tls 'hub-cert.pem'
        $psi.EnvironmentVariables['HHD_TLS_KEY'] = Join-Path $tls 'hub-key.pem'
    }
    $p = [Diagnostics.Process]::Start($psi)
    $p.StandardInput.WriteLine($Passphrase)
    $p.StandardInput.Close()
    $p.WaitForExit()
    return $p.ExitCode
}
