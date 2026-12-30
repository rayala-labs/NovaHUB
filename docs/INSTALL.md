# Nova Hub: install on a new server

**Author:** Kaveen Rayala

For IT engineers. Full parameter reference: [INSTALL-WindowsServer.md](INSTALL-WindowsServer.md). Roles and domain sign-in: [APP-ROLES.md](APP-ROLES.md).

## Quick install: the offline installer (recommended)

One file, everything bundled: a private CPython 3.12, every pip wheel, the built web UI and the PowerShell scripts.
The server needs no internet, no Python, no Node and no extra PowerShell modules. Nothing goes on PATH.

| File | Use |
|---|---|
| `NovaHub-Setup-<version>.exe` | Double-click on the server. Unpacks to a temp folder, asks for administrator rights, runs the wizard, cleans up. |
| `NovaHub-<version>.zip` | Same content as a zip. Unzip anywhere on the server and run `Setup.cmd`. Use this for silent installs with parameters. |
| `SHA256SUMS.txt` | Hashes of both. Check with `Get-FileHash` after copying. |

The exe is an IExpress self-extractor (built into Windows) around the zip; it runs only PowerShell. It is not code-signed,
so SmartScreen may ask for confirmation; the zip avoids that.

### Interactive

Run `NovaHub-Setup-<version>.exe` (or `Setup.cmd` from the unzipped folder). Windows asks for administrator rights
first, then the setup window opens (light Hub theme; `-Console` asks the same questions in the console instead):

| Page | Default |
|---|---|
| Program folder (python, venv, app, scripts) | `C:\Program Files\Nova Hub` |
| **Database folder** (`hub.db`) | `<DataDir>\data` unless another folder is chosen during setup or with `-DatabaseDir`. It must be new, empty or already hold `hub.db`, on a local fixed drive. An upgrade keeps it. |
| **Data folder** (config, logs, backups, TLS files) | A local data folder selected during setup. Silent deployments can set it with `-DataDir`; otherwise setup selects the standard application-data location. |
| HTTPS port | `8443` (setup refuses a port that is already in use) |
| Certificate | 1) new self-signed in Local Computer › Personal (browsers warn until replaced), 2) pick an existing CA-issued certificate there (listed with subject, expiry and thumbprint; the key must be exportable RSA), 3) none (HTTP, test only) |
| Firewall | Allow inbound TCP on the port for Domain/Private profiles. |
| First admin | Password for the built-in `admin` (typed twice, hidden; at least 12 characters; only a PBKDF2 hash is stored, nothing is logged). |

There is no service-account or domain question: service `NovaHub` (display name "Nova Hub") always runs as the
virtual account `NT SERVICE\NovaHub`. Domain sign-in, AD groups and credential sets are configured later in the Hub
(Settings). The Install page shows the live log; Finish has **Open Nova Hub**.

- **Log:** every run writes `C:\ProgramData\NovaHub\setup-<timestamp>.log`; the path is shown when setup fails.
  If the service does not start, the log has a "Why the service did not start" block: the Service Control Manager events (7000/7009/7023/7024/7031/7034), Python or crash events, the service exit code with its meaning, and the tail of the app log. Before starting the service, setup also checks that `pythonservice.exe` loads (its DLLs sit next to it).
  After the start, setup checks `https://127.0.0.1:<port>/api/health` over TLS 1.2 and accepts only the certificate it just created or reused (by thumbprint). Each distinct probe error is logged once with its inner reason.
- **Failure:** a failed install is rolled back (service, Apps entry, shortcut, firewall rule, program folder and a
  certificate it created are removed). The data folder is kept.
- **Unfinished earlier install:** setup finds it, removes it and installs again, reusing its data folder and certificate. `Setup.cmd -Inspect` shows what is there without
  changing anything (no elevation needed).

### Silent

```powershell
# elevated prompt, from the unzipped folder
.\Setup.cmd -Silent                                            # default data location, port and service identity
.\Setup.cmd -Silent -DataDir <data-folder> -Port <https-port> -Tls Thumbprint -TlsThumbprint <40-hex thumbprint> `
           -ServiceAccount 'EXAMPLE\svc-hub$' -FirewallRemoteAddress <management-subnet>,LocalSubnet
.\Setup.cmd -Silent -WhatIf                                    # dry run: prints every step, changes nothing

# or with the exe
NovaHub-Setup-<version>.exe /Q                                    # silent, all defaults
NovaHub-Setup-<version>.exe /T:C:\Temp\hubsetup /C                # unpack only, then: C:\Temp\hubsetup\Install.cmd -Silent -DataDir E:\NovaHub
```

Other switches: `-Tls SelfSigned -TlsDnsName hub01,hub01.corp.example.com`, `-Tls None`, `-NoFirewall`, `-InstallDir`,
`-SkipAdminPassword`. Silent mode never asks for a password: create the admin afterwards on the server at
`https://localhost:<port>/` (first-run setup accepts local connections only) or with
`& 'C:\Program Files\Nova Hub\deploy\Set-NovaHubAdminPassword.ps1'`.

### Data folder layout

| Path | Contents |
|---|---|
| `<DataDir>\appsettings.Local.json` | Machine settings (data and log folders). No secrets. |
| `<DataDir>\data\hub.db` (or the chosen database folder) | SQLite: users, roles, AD mappings, components, credential sets (DPAPI), alarms, history, audit. Plus the JSON stores. |
| `<DataDir>\logs\` | Daily logs. |
| `<DataDir>\backups\` | Copy of `hub.db` (`hub-<time>.db`) taken before every upgrade (last 5 kept). |
| `<DataDir>\tls\` | `hub-cert.pem` and `hub-key.pem` exported from the chosen certificate. The key file is readable only by SYSTEM, Administrators and the service account. |

`<InstallDir>\install.json` records the data folder, port and TLS paths (no secrets) so upgrade, uninstall and
`Set-NovaHubAdminPassword.ps1` find them without parameters.

### Upgrade

Run the new `NovaHub-Setup-<version>.exe` (or `Setup.cmd -Silent` from the new zip) on the server. Setup sees the existing
install and upgrades in place. Read-only preflight checks finish before the service is stopped. The complete new runtime,
app and venv are staged under `<InstallDir>\releases`; after the database and settings backup, `python`, `venv` and `app`
links switch to that release. The running and previous releases are kept. If health checks fail, the links switch back to
the untouched previous release; a database backup is restored only when its schema changed. The data folder, port,
certificate and service account are kept; pass `-Port` or `-Tls ...` only to change them.
A CA-issued certificate set in **Settings › Certificate** is always kept on upgrade and repair (`-Tls SelfSigned` is ignored).

Manual rollback (elevated) lists the available releases and switches to the previous one:

```powershell
.\Setup.cmd -Rollback
.\Setup.cmd -Rollback -To <release-folder-name>
.\Setup.cmd -Rollback -RestoreDatabase   # only when the older version cannot read the changed schema
```

`-RestoreDatabase` keeps the replaced database aside. A failed manual rollback switches the links back to the release
that was running. Never delete `<InstallDir>\releases` to roll back.

### Change the certificate after install

**Settings › Certificate** (local `admin` / Administrator role only) shows the current certificate and **Change certificate**:
pick a server-auth certificate with a private key from Local Computer › Personal, or upload a PFX. Hub checks the host
name/FQDN is in the SAN, expiry, the key and the chain (untrusted chain = warning), then the SYSTEM task
`<ServiceName> Certificate` writes `<DataDir>\tls`, restarts the service and rolls back if it is not healthy within 60 s.
Console equivalent (elevated): `deploy\Set-NovaHubCertificate.ps1 -Thumbprint <thumbprint>` or
`-PfxPath <file>` (password read from the prompt or stdin, never a parameter); add `-WhatIf` to run only the checks.

### Uninstall

Settings › Apps › Nova Hub › Uninstall (the Start menu also gets a "Nova Hub" shortcut to the web page), or `& 'C:\Program Files\Nova Hub\deploy\Setup-NovaHub.ps1' -Uninstall`.
It opens the uninstall window (`-Console` asks in the terminal, `-Silent` asks nothing) and removes the service, the
firewall rule, the Apps entry and the program folder. **The data folder and database are kept** unless you tick the delete
box or pass `-RemoveData`; that also removes the self-signed certificate setup created. Other certificates stay.

### Build the installer (build machine with PyPI and npm access)

```powershell
git clone <repository-url>
cd <repository-folder>
.\deploy\Build-NovaHubInstaller.ps1 -PythonDir <path\to\python312> -NodeDir <path\to\node22> -OutDir <path\to\out> [-NssmPath <nssm.exe>]
```

`-PythonDir` is a full CPython 3.12 x64 folder (python.exe, Lib, DLLs, with venv). Without `-NssmPath` the service uses the
bundled pywin32 host. `-NoExe` builds only the zip.

## Manual install with the scripts

The installer above wraps these steps. Use them when you need full control.

## 1. Prerequisites

| Item | Requirement |
|---|---|
| Target server | Windows Server 2019, 2022 or 2025, x64. Elevated PowerShell 5.1 or later. No extra PowerShell modules. |
| Python | Portable CPython 3.12 (win_amd64): python.exe, Lib, DLLs. It is used to build the package, and the package carries it to the server. Nothing goes on PATH. |
| Node.js | Build machine only: Node 22, for `npm ci` and `npm run build`. Not needed on the server. |
| Service host | `nssm.exe` (preferred). If NSSM is missing, the bundled pywin32 wheel is used. |
| Service account | None needed at install: the service runs as `NT SERVICE\NovaHub`. For AD lookups and share browsing later, a silent install can use a gMSA (`-ServiceAccount 'DOMAIN\svc-hub$'`). |
| Network out | 443 to the Connection Servers and vCenter. 9443 to the UAGs. 636 (LDAPS) to the domain controllers. All Horizon calls are read-only GETs. |
| Network in | The listener port (examples use 8443) from the help desk subnets. |
| TLS (optional) | Certificate and private key exported as PEM (`cert.pem`, `key.pem`). |

## 2. Get the code and build the package (build machine with PyPI and npm access)

```powershell
git clone <repository-url>
cd <repository-folder>
.\deploy\Build-NovaHubPackage.ps1 -PythonDir <path\to\python312> -OutDir <path\to\hub-package> -NssmPath <path\to\nssm.exe> -NodeDir <path\to\node22>
```

- The script builds the UI (`npm ci`, `npm run build`), downloads pinned wheels into `wheelhouse\` and writes `manifest.json` (commit plus SHA-256 of every file).
- `-NodeDir` is only needed if Node isn't on PATH. `-SkipWebBuild` reuses an existing `web\dist`.
- Copy the whole package folder to the server. The install runs offline.

## 3. Install (on the server, elevated)

```powershell
cd <path\to\hub-package>
.\deploy\Install-NovaHub.ps1 -PackageDir . -Port 8443 -ServiceAccount 'DOMAIN\svc-hub$' -WhatIf   # dry run, changes nothing
.\deploy\Install-NovaHub.ps1 -PackageDir . -Port 8443 -ServiceAccount 'DOMAIN\svc-hub$' `
    -TlsCertPem <path\cert.pem> -TlsKeyPem <path\key.pem> -FirewallRemoteAddress '<help desk subnet>,LocalSubnet'
```

- **No password-based service accounts:** `-ServiceAccount` takes only the virtual account, LocalService/NetworkService or a gMSA. Domain credentials are set up in the Hub after install.
- **Without TLS:** omit `-TlsCertPem`/`-TlsKeyPem`. The Hub then serves HTTP. The key file is ACL'd to the service account.
- **What it creates:**
  - Windows service `NovaHub` (display name "Nova Hub"), Automatic (Delayed Start), with restart-on-failure.
  - Firewall rule `NovaHub-In-TCP` (Domain and Private profiles).
  - ACLs for the service account.
  - A health check on `GET /api/health`.

| Location | Contents |
|---|---|
| `%ProgramFiles%\Nova Hub` | `python\`, `venv\` and `app\`. Replaced on upgrade. |
| `%ProgramData%\NovaHub\appsettings.Local.json` | Machine settings and overrides. No secrets. |
| `%ProgramData%\NovaHub\data\` | `hub.db` (SQLite: users, roles, AD mappings, monitored components, credential sets, alarms, history, audit) plus JSON stores such as `shares.json`, `prefs.json` and `ad-cache.json`. |
| `%ProgramData%\NovaHub\logs\` | `helpdesk-yyyyMMdd.log`, `service-stderr.log`. |

Config precedence: `app\appsettings.json` → `appsettings.Production.json` → `appsettings.Local.json` → environment variables (`Section__Key`) → command line.

## 4. First sign-in and configuration (all in the app)

1. **Local admin.** Open `https://localhost:<port>/` on the server and finish setup: set the built-in `admin` password. Setup only works from localhost.
   - Alternative (elevated): `.\deploy\Set-NovaHubAdminPassword.ps1`. It reads the password from a prompt and pipes it on stdin, never on a command line.
   - The same script resets a lost admin password or clears a lockout.
2. **AD domain.**
   - Go to Settings › Access control › Domains & groups and add the domain.
   - Enter the directory's NetBIOS and DNS names, then Test connection. This runs LDAPS and an anonymous rootDSE read; no credentials are used.
3. **Group mapping.**
   - On the same tab, under Group mappings, map a directory group such as `EXAMPLE\hub-admins` to Administrator. Add Viewer, Service Desk or custom roles as needed.
   - Sign out, then sign in as `EXAMPLE\<user>` to confirm.
4. **Credential sets.**
   - Go to Settings › Monitored components › Credential sets › Add, and use a read-only Horizon administrator account.
   - Passwords are typed into the secure field only. They are DPAPI-encrypted under the service account on this server and never shown again.
   - Never put credentials in appsettings files or scripts.
5. **Pods and components.**
   - Go to Monitored components and add the Connection Servers, UAGs and vCenters: FQDN, port, pod, environment and credential set.
   - Run Test connection on each (one read-only GET).
6. **Configuration-file credentials** (optional, elevated): `.\deploy\Set-NovaHubAlarmCredential.ps1` and `.\deploy\Set-NovaHubUagCredential.ps1` protect accounts named in `appsettings.Local.json` instead of credential sets. Outbound Teams alerts stay off unless explicitly enabled.

## 5. Backup

- **What to back up:** everything under `%ProgramData%\NovaHub` (config plus `data\`). The app folder is rebuilt from the package.
- **How:** use Settings › Backup & restore › Nova Hub › Export or `deploy\Backup-NovaHub.ps1`. For a file copy, take a consistent copy of `hub.db` by stopping the service briefly, or by copying with the SQLite `.backup` command, together with the JSON stores.
- **Moving to another server:** DPAPI credential sets only decrypt for the same service account on the same server. A `.hubbackup` made with Export carries them, re-encrypted with the passphrase; after a plain file copy, re-enter every credential set password in the app.

## 6. Upgrade

```powershell
# build a new package (step 2), copy it to the server, then:
.\deploy\Install-NovaHub.ps1 -Upgrade -PackageDir <path\to\hub-package-new> -WhatIf
.\deploy\Install-NovaHub.ps1 -Upgrade -PackageDir <path\to\hub-package-new>
```

- Preflight is read-only. The new release and venv are staged before the service stops.
- The database and settings are backed up, then links switch to the new release. The current and previous releases are kept.
- It restarts and checks health. A failure switches back to the untouched previous release; schema changes also restore the pre-upgrade database.
- Data, port, TLS and service account are retained. Pass `-Port` or the TLS options again only if you are changing them.
- Roll back with `Setup.cmd -Rollback`; add `-To <release-folder-name>` or `-RestoreDatabase` when required.
- Uninstall: `-Uninstall` keeps the data; `-Uninstall -RemoveData` deletes it.

## 7. Verification checklist

- [ ] `Get-Service NovaHub` shows Running, StartType Automatic.
- [ ] `Invoke-WebRequest https://localhost:<port>/api/health -UseBasicParsing` returns 200 with `"status":"ok"`.
- [ ] From a help desk workstation, `https://<hub-fqdn>:<port>/` loads and the certificate is trusted (no browser warning).
- [ ] `admin` sign-in works. An assigned directory-group member signs in with the expected role. A non-member is refused or receives only its mapped role.
- [ ] Every Connection Server, UAG and vCenter passes Test connection. The Dashboard shows each pod with live session counts.
- [ ] Alarms and history populate within a few minutes (pollers run inside the service).
- [ ] `%ProgramData%\NovaHub\logs` has today's log with no repeated errors.
- [ ] The backup job covers `%ProgramData%\NovaHub`.

## Troubleshooting

- **Startup errors:** check the logs folder, then Event Viewer › Application.
- **Console run as the service account:** from `%ProgramFiles%\Nova Hub\app`, run `..\venv\Scripts\python.exe -m hhd serve --port 8099`.
- **Resolved config:** `python -m hhd check` prints the resolved config, data folder and web root without starting the server.
- **AD or share calls fail but Horizon works:** the service is on the virtual account. Reinstall with a gMSA.
