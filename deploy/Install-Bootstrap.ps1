# Runs inside NovaHub-Setup.exe (IExpress, hidden window): asks for administrator rights (UAC) first, unpacks
# NovaHub.zip to a private temp folder, opens the setup wizard (or runs deploy\Setup-NovaHub.ps1 for -Silent,
# -Console, -Uninstall, -WhatIf), then removes the temp copy. Data is never written here.
$ErrorActionPreference = "Stop"
$here = $PSScriptRoot
$stage2 = @($args | Where-Object { "$_" -ieq "-Stage2" }).Count -gt 0
$rest = @($args | Where-Object { "$_" -ine "-Stage2" })
function Has([string[]]$names) { @($rest | Where-Object { $names -icontains "$_" }).Count -gt 0 }
$silent = Has @("-Silent")
$dry = Has @("-WhatIf", "-NoService", "-Inspect")
$wizard = -not ($silent -or $dry -or (Has @("-Console", "-Uninstall")))
function Show-Box([string]$text) {
  try { Add-Type -AssemblyName System.Windows.Forms; [void][System.Windows.Forms.MessageBox]::Show($text, "Nova Hub Setup") } catch { Write-Host $text }
}
function Q([string]$s) { if ($s -match '\s') { '"' + $s.TrimEnd('\') + '"' } else { $s } }

if (-not $stage2 -and -not $silent -and -not $dry) {
  # Interactive: elevate at the start, in a hidden window for the wizard or a visible one for console modes.
  $argv = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-STA") + $(if ($wizard) { @("-WindowStyle", "Hidden") } else { @() }) +
    @("-File", (Q $PSCommandPath), "-Stage2") + @($rest | ForEach-Object { Q "$_" })
  try { $pr = Start-Process -FilePath "powershell.exe" -ArgumentList $argv -Verb RunAs -Wait -PassThru; exit $pr.ExitCode }
  catch { Show-Box "Nova Hub setup needs administrator rights.`n`n$($_.Exception.Message)"; exit 5 }
}
$p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $dry -and -not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Error "Run NovaHub-Setup.exe from an elevated prompt for a silent install."; exit 5
}

$dest = Join-Path $env:TEMP ("NovaHub-setup-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
$code = 1
try {
  Write-Host "Unpacking Nova Hub to $dest ..."
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  [IO.Compression.ZipFile]::ExtractToDirectory((Join-Path $here "NovaHub.zip"), $dest)
  $code = 90
  if ($wizard) {
    # Start via .lnk + hub.ico so the taskbar / window chrome are not the PowerShell icon.
    . (Join-Path $dest "deploy\NovaHub.Setup.ps1")
    $wiz = Join-Path $dest "deploy\Setup-NovaHubWizard.ps1"
    $ico = Resolve-HubSetupIcon -PackageDir $dest -ScriptRoot (Join-Path $dest "deploy")
    $code = Start-HubWizardWithIcon -WizardPath $wiz -PackageDir $dest -IconPath $ico
  }
  if ($code -eq 90) {
    if ($wizard) {
      # The window could not open (no WPF): continue with the console questions in a visible window.
      $argv = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Q (Join-Path $dest "deploy\Setup-NovaHub.ps1")), "-Console", "-PackageDir", (Q $dest))
      $code = (Start-Process -FilePath "powershell.exe" -ArgumentList $argv -Wait -PassThru).ExitCode
    }
    else {
      & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $dest "deploy\Setup-NovaHub.ps1") @rest -PackageDir $dest
      $code = $LASTEXITCODE
    }
  }
}
catch { if ($wizard) { Show-Box "Nova Hub setup failed: $($_.Exception.Message)" } else { Write-Host $_ -ForegroundColor Red } }
finally { Remove-Item -LiteralPath $dest -Recurse -Force -ErrorAction SilentlyContinue }
if (-not $silent -and -not $wizard -and -not ((Has @("-Uninstall")) -and -not (Has @("-Console")))) { [void](Read-Host "Setup finished (exit code $code). Press Enter to close") }
exit $code
