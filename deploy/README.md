# deploy/ — Nova Hub

**Author:** Kaveen Rayala

Offline package, Windows service installer, upgrade/uninstall, backup/restore, TLS and credential helpers for **Nova Hub**.

| Script | Use |
|---|---|
| `Build-NovaHubInstaller.ps1` | Build box: builds the package, then `NovaHub-<ver>.zip` and the self-extracting `NovaHub-Setup-<ver>.exe` (IExpress). |
| `Setup-NovaHub.ps1` / `Setup.cmd` | Server: setup wizard (`-Console` for questions in the window), `-Silent` install, in-place upgrade, `-Uninstall` (keeps data unless `-RemoveData`), `-Inspect` (read-only state). The service runs as `NT SERVICE\NovaHub`; directory integration and credentials are configured later in Nova Hub. Setup selects the standard application-data location unless `-DataDir` is provided. Every run writes a setup log; a failed install is rolled back with data retained. |
| `Setup-NovaHubWizard.ps1` | The setup window (WPF, Hub light theme): Welcome, Install folder, Data and database, Port and certificate, Firewall, First admin, Install, Finish. |
| `NovaHub.Setup.ps1` | Helper: checked native calls (sc.exe/icacls/robocopy), rollback journal, install-state detection, setup log. |
| `NovaHub.Tls.ps1` | Helper: exports a LocalMachine\My certificate (or a new self-signed one) to the PEM pair the listener reads. |
| `Install-Bootstrap.ps1` | Runs inside the exe: asks for admin rights (UAC), unpacks the zip to a temp folder and opens the wizard (or Setup for `-Silent`/`-Console`/`-Uninstall`). |
| `Build-NovaHubPackage.ps1` | Build box: builds the UI, copies the backend, a portable CPython 3.12 and the wheelhouse into one offline package. |
| `Install-NovaHub.ps1` | Server: install, `-Upgrade` (with rollback) or `-Uninstall` the Windows service. `-WhatIf` for a dry run. |
| `Import-HorizonReach.ps1` | Server: import history from a Horizon Reach `Local.db` copy (`python -m hhd import-reach`; `-DryRun` to count only). |
| `Backup-NovaHub.ps1` | Server: back up this Hub to one `.hubbackup` (database, settings, saved credentials re-encrypted with a passphrase, TLS certificate). Passphrase on stdin. Same as Settings › Backup & restore › Export. |
| `Restore-NovaHub.ps1` | Server (elevated): restore a `.hubbackup` from this or another Hub (`-DryRun` first). Same as Settings › Backup & restore › Import. |
| `Set-NovaHubAdminPassword.ps1` | Server: set or reset the built-in `admin` password (stdin to `python -m hhd --set-admin-password`). |
| `Set-NovaHubCertificate.ps1` | Server: change the TLS certificate (`-Thumbprint` from LocalMachine\My or `-PfxPath`, password over stdin); checks, restarts, rolls back if unhealthy. Also run by the `<ServiceName> Certificate` task for Settings › Certificate. |
| `Set-NovaHubAlarmCredential.ps1` | Server: DPAPI-protect the fallback read-only Horizon account, used for Connection Servers without a credential set. |
| `Set-NovaHubUagCredential.ps1` | Server: DPAPI-protect the UAG Monitoring account (REST 9443, GET only). |
| `Start-NovaHub.ps1` | Console run for testing (`python -m hhd serve`), no service. |

Quick start: [docs/INSTALL.md](../docs/INSTALL.md). Full reference: [docs/INSTALL-WindowsServer.md](../docs/INSTALL-WindowsServer.md).

Database: `<DataDir>\data\hub.db`, or `hub.db` in the folder given with `-DatabaseDir`. `Install-NovaHub.ps1 -Upgrade` backs it up to `<DataDir>\backups\hub-<time>.db` first.
