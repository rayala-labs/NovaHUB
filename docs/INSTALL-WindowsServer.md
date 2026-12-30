# Install on Windows Server (Windows service)

**Author:** Kaveen Rayala

The app is a Python (FastAPI) backend plus the React UI, run by a private copy of Python. Nothing is installed
system-wide: no Python on PATH, no MSI, no .NET. The same code runs two ways:

- **Console** (testing): `deploy\Start-NovaHub.ps1 -Python <python.exe> -Port 8091`.
- **Windows service** (production): `deploy\Install-NovaHub.ps1`. The alarm, component and history pollers run inside the service.

## 1. Server prerequisites

| Need | Why |
|---|---|
| Windows Server 2019/2022/2025, x64 | The package carries CPython 3.12 (win_amd64) and its wheels. |
| Elevated PowerShell 5.1+ | Creating the service, firewall rule and ACLs. `-WhatIf` runs without elevation. |
| Service account | `NT SERVICE\NovaHub` (virtual account; setup asks nothing). A **gMSA** (`-ServiceAccount`, silent installs) gives SMB share browsing (FSLogix, profiles) a domain identity; the virtual account only has the computer account on the network. Domain credentials for AD and Horizon are set up in the Hub. |
| Outbound 443 to the Connection Servers, 9443 to UAGs | Read-only REST (GET) with the accounts saved as credential sets in the Hub. |
| Service host | **NSSM** (`nssm.exe`, preferred) or the bundled **pywin32** wheel (used automatically when NSSM isn't there). |
| Optional: PEM certificate and key | HTTPS. Export from the machine store as PEM (`cert.pem`, `key.pem`); the key file gets read access for the service account only. |

## 2. Build the package (build box with PyPI and npm access)

```powershell
.\deploy\Build-NovaHubPackage.ps1 -PythonDir <python-folder> -OutDir <package-folder> -NssmPath <nssm.exe>
```

`-PythonDir` is a portable CPython 3.12 folder (python.exe, Lib, DLLs). The package has `python\`, `wheelhouse\`
(all wheels pinned in `backend\requirements*.txt`), `app\` (hhd, collectors, built UI in `wwwroot\`, appsettings),
`deploy\`, `tools\nssm.exe` and `manifest.json` (commit, versions, SHA-256 of every app file). Copy the folder to the server.
The server installs offline from the wheelhouse.

## 3. Dry run, then install

```powershell
cd <package-folder>
.\deploy\Install-NovaHub.ps1 -PackageDir . -Port 8443 -WhatIf                       # lists every step, changes nothing
.\deploy\Install-NovaHub.ps1 -PackageDir . -Port 8443 -ServiceAccount 'EXAMPLE\svc-hub$'  # elevated
.\deploy\Set-NovaHubAdminPassword.ps1
```

| Parameter | Default | Notes |
|---|---|---|
| `-PackageDir` | parent of the script folder | Output of the build script. |
| `-PythonDir` | `<PackageDir>\python` | Use another portable CPython 3.12. |
| `-InstallDir` | `%ProgramFiles%\Nova Hub` | `python\`, `venv\`, `app\`. Replaced on upgrade. |
| `-DataDir` | `%ProgramData%\NovaHub` | `appsettings.Local.json` and `data\`. Kept on upgrade and uninstall. |
| `-DatabaseDir` | `<DataDir>\data` | Folder for `hub.db`. Install only; an upgrade keeps the configured folder. Kept on uninstall. |
| `-LogDir` | `<DataDir>\logs` | App logs and service stdout/stderr. |
| `-Port` / `-BindAddress` | 8443 / 0.0.0.0 | Listener and firewall port. |
| `-TlsCertPem` / `-TlsKeyPem` | none | HTTPS on `-Port`. |
| `-ServiceAccount` | `NT SERVICE\NovaHub` | gMSA (`CORP\svc-hub$`) or any account that needs no password. |
| `-ServiceHost` | Auto | `Nssm` or `Pywin32`. Auto picks NSSM (`-NssmPath`, `<PackageDir>\tools\nssm.exe`, or PATH), else pywin32. |
| `-ServiceName` | NovaHub | Display name "Nova Hub". |
| `-FirewallRemoteAddress` / `-NoFirewall` | Any | e.g. `<management-subnet>,LocalSubnet`. Domain and Private profiles. |
| `-NoStart` | off | Register but don't start. |

What it sets up:

- `InstallDir\python` (private runtime), `InstallDir\venv` (built offline: `pip install --no-index --find-links wheelhouse`), `InstallDir\app`.
  `python -m hhd check` runs against the new venv before the service is registered.
- Service, **Automatic (Delayed Start)**, running `venv\Scripts\python.exe -m hhd serve` (NSSM) or `hhd.winservice` (pywin32).
- Recovery: restart after 10 s, 30 s, 2 min; failure count resets daily; also restarts on non-crash exits (`sc.exe failureflag 1`).
  Under NSSM the app is also restarted on any exit after 10 s.
- Service environment (registry `Environment` value): `HHD_SERVICE=1`, `HHD_CONFIG=<DataDir>\appsettings.Local.json`, `HHD_PORT`,
  `HHD_HOST`, `HHD_WEB_ROOT`, `HelpDesk__DataDirectory`, `HelpDesk__LogDirectory`, and `HHD_TLS_CERT`/`HHD_TLS_KEY` for HTTPS.
- `appsettings.Local.json`: machine settings (data and log folders). Anything in `appsettings.json` can be overridden here (Horizon servers,
  Reach thresholds, alarm rules). **No secrets.** Credentials are DPAPI-protected by the credential scripts and never returned by the API.
- ACLs: the service account gets read on the install folder and config, modify on `data` and the log folder.
- Firewall rule `NovaHub-In-TCP`. Health check: waits for `GET /api/health` to answer 200.

## 4. Upgrade

```powershell
.\deploy\Install-NovaHub.ps1 -Upgrade -PackageDir <new-package-folder> -WhatIf
.\deploy\Install-NovaHub.ps1 -Upgrade -PackageDir <new-package-folder>
```

Runs read-only preflight, then stages a complete runtime, app and venv under `<InstallDir>\releases` while the current
version is still running. It stops the service, backs up the database and settings, then switches the `python`, `venv`
and `app` links to the staged release. It re-applies service settings, starts and checks health. **If a check fails, the
links switch back to the untouched previous release.** A database backup is restored automatically only when the schema
changed. The current and previous releases are kept. Config, data and logs are retained.

```powershell
.\Setup.cmd -Rollback
.\Setup.cmd -Rollback -To <release-folder-name>
.\Setup.cmd -Rollback -RestoreDatabase
```

Manual rollback switches links only. `-RestoreDatabase` is for an older release that cannot read the changed schema; the
database it replaces is kept aside. A failed rollback switches back to the release that was running.

## 5. Uninstall

```powershell
.\deploy\Install-NovaHub.ps1 -Uninstall              # keeps DataDir
.\deploy\Install-NovaHub.ps1 -Uninstall -RemoveData  # also deletes config, stores and logs
```

## Configuration precedence

`app\appsettings.json` → `app\appsettings.Production.json` → `HHD_CONFIG` (`<DataDir>\appsettings.Local.json`) → environment variables
(`Section__Key`) → command line (`--port`, `--host`, `--cert`, `--key`).

## Nova Hub admin password and roles

The first time you open the app it asks for the built-in `admin` password ("Finish setup", only from the server itself).
Or from an elevated PowerShell: `deploy\Set-NovaHubAdminPassword.ps1` (pipes the password on stdin to
`python -m hhd --set-admin-password`; it is never put on a command line or written to disk). Then add users, roles and
group mappings in Settings > Access control. See [APP-ROLES.md](APP-ROLES.md).

## First-time setup order: app admin → credential sets → servers

1. **App admin.** Set the `admin` password (above). Users sign in to the Hub only; there is no separate Horizon sign-in. Help Desk actions ask for the operator's own password (see [HELPDESK-ACTIONS.md](HELPDESK-ACTIONS.md)).
2. **Credential sets.** Settings > Monitored components > Credential sets > + Add credential set. Use a read-only Horizon
   administrator (for example `DOMAIN\<service account> (read-only)`). The password is DPAPI-encrypted under the service account
   and never returned to the browser.
3. **Servers.** Monitored components > + Add CS / + Add UAG / + Add vCenter: FQDN, port, pod, env, credential set, then
   **Test connection** (one read-only GET). Every Horizon read uses the set assigned to that Connection Server, server-side.
4. Until a Connection Server has a set, admins see a short hint linking to this page; other users see empty pages with a one-line reason.

## Alarms, components and UAG checks

Off until a read-only credential is saved. Credential sets are the normal way; `deploy\Set-NovaHubAlarmCredential.ps1` and
`deploy\Set-NovaHubUagCredential.ps1` protect accounts named in the configuration file (UAG REST on 9443, Monitoring role, GET only). See [ALARMS.md](ALARMS.md). Outbound Teams alerts are off by default.

## Troubleshooting

- `Get-Service NovaHub`, then `<DataDir>\logs` (`helpdesk-yyyyMMdd.log`, `service-stderr.log`), then Event Viewer → Application.
- Run it in a console as the same account to see startup errors:
  `& "C:\Program Files\Nova Hub\venv\Scripts\python.exe" -m hhd serve --port 8099` from `C:\Program Files\Nova Hub\app`.
- `python -m hhd check` prints the resolved config, data folder and web root without starting the server.
- Share or AD calls fail but Horizon works: the service is on the virtual account. Reinstall with a gMSA.

## Move Nova Hub to a new server (Backup & restore)

On the old server, sign in as an administrator and use **Settings › Backup & restore › Nova Hub › Export** (passphrase of
12+ characters), or run `deploy\Backup-NovaHub.ps1`. The `.hubbackup` holds a consistent copy of `hub.db`, `appsettings.Local.json`,
the saved credentials (re-encrypted with the passphrase; DPAPI secrets don't move otherwise) and the TLS certificate pair.
Install the same or a newer Hub on the new server, then use **Import** (upload, passphrase, Dry run, Import) or, elevated:

```powershell
& "<install-folder>\deploy\Restore-NovaHub.ps1" -File <backup-file.hubbackup> -DryRun
& "<install-folder>\deploy\Restore-NovaHub.ps1" -File <backup-file.hubbackup>
```

The current database is backed up to `<DataDir>\data\backups` first. Backups from older versions are migrated; a backup from a newer
version is refused until this server is upgraded. The service restarts and re-encrypts the credentials for its account. The
console export can't read credentials saved by the service account; use Export in the web app for a complete package.

## Import history from Horizon Reach

Copy Horizon Reach's `Local.db` from the Reach server (only that file; not `Serviceconfiguration.json`) to the Hub server, let
the Hub poll Horizon once, then run from an elevated PowerShell:

```powershell
& "<install-folder>\deploy\Import-HorizonReach.ps1" -Source <reach-database-copy> -DryRun
& "<install-folder>\deploy\Import-HorizonReach.ps1" -Source <reach-database-copy>
```

The copy is opened read-only. The Hub database is backed up to `<DataDir>\data\backups` before the import writes anything.
Pods, pools, farms and global entitlements are matched by name; anything the Hub doesn't know yet is listed and skipped, and
a later re-run adds only what is missing. All history is imported unless `Reach:History:RetentionDays` or
`Reach:Alarms:RetentionDays` is set (default 0, keep everything); rows older than those limits are skipped. `-Zone` is the
time zone of the times stored by Reach: `UTC` (default), `auto` or an IANA name.
