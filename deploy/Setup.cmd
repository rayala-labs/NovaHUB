@echo off
rem Nova Hub setup. Wizard: Setup.cmd   Console: Setup.cmd -Console   State: Setup.cmd -Inspect   Silent: Setup.cmd -Silent [-DataDir E:\NovaHub] [-Port 8443] [-Tls Thumbprint -TlsThumbprint THUMBPRINT]
set "HUBSETUP=%~dp0Setup-NovaHub.ps1"
if not exist "%HUBSETUP%" set "HUBSETUP=%~dp0deploy\Setup-NovaHub.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%HUBSETUP%" %*
exit /b %ERRORLEVEL%
