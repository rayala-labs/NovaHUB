# Nova Hub virtual appliance

**Author:** Kaveen Rayala

The appliance runs Nova Hub on Rocky Linux 10 x86_64 and is deployed from an OVA. It is separate from the Windows
[Nova Hub Relay](NOVA-HUB-RELAY.md).

## Appliance contract

| Item | Contract |
| --- | --- |
| OS | Rocky Linux 10 x86_64, SELinux enforcing |
| Runtime identity | Dedicated `nova-hub` system account; no shell, sudo or interactive password |
| Service | `nova-hub.service`, systemd hardening, HTTPS only on TCP 8443 |
| Application | `/opt/nova-hub/releases/<version>` with atomic `current` link |
| Configuration | `/etc/nova-hub/appsettings.Local.json`, root-owned, runtime-readable |
| Mutable data | `/var/lib/nova-hub` on a separate virtual disk |
| Logs | systemd journal plus `/var/log/nova-hub` and `/var/log/nova-hub-service` |
| TLS | `/etc/nova-hub/tls`; private key `0640 root:nova-hub` |
| Update | Offline archive checked by SHA-256, staged release, health check, rollback |
| First boot | No default password; the first Hub `admin` password is the OVF admin password, changed at first sign-in |

Default virtual hardware is 4 vCPU, 8 GiB RAM, a 40 GiB thin OS disk and an 80 GiB thin data disk.

The runtime unit is `deploy/appliance/systemd/nova-hub.service`. It has no Linux capabilities or sudo, requires the
certificate and key files before start, permits writes only under the Hub data and log roots, and sets
`HHD_REQUIRE_TLS=1`.

The exported image carries hostname `nova-hub`, an empty resolver file and no DHCP or NetworkManager lease state. DNS,
address and gateway come only from the OVF properties or DHCP after deployment.

## Deploy and first sign-in

1. Deploy the OVA in vCenter, set the network properties and enter both account passwords.
2. Power on. The console shows the version, `https://<IPv4>:8443`, `admin@<IPv4>` and the first-boot result.
3. Sign in to the operating system as `admin` and change the `admin` and `root` passwords.
4. Open `https://<appliance>:8443`, sign in as `admin` with the OVF admin password and set a new Hub password.
5. Replace the self-signed certificate in Settings > Certificate.

## OVF properties

First boot reads only these network properties. Unknown properties are rejected. DHCP is the default when no static
address is supplied.

- `guestinfo.novahub.hostname`
- `guestinfo.novahub.ipv4.address`
- `guestinfo.novahub.ipv4.prefix`
- `guestinfo.novahub.ipv4.gateway`
- `guestinfo.novahub.dns`
- `guestinfo.novahub.ntp`
- `guestinfo.novahub.timezone`

The guest reads each `guestinfo.novahub.*` key first and takes any absent key from the vApp OVF environment
(`guestinfo.ovfEnv`: one bounded 64 KB read, DOCTYPE/ENTITY refused, only the requested keys, duplicates refused).

### OS account passwords

Two masked properties (`ovf:password="true"`, 12-128 characters) are read only by `nova-hub-accounts.service`:

- `guestinfo.novahub.admin.password`
- `guestinfo.novahub.root.password`

Both are required, must differ, must be printable ASCII without `:` and use three of lower / upper / digit / symbol. An
invalid password leaves admin and root locked and the console shows `First boot: failed (accounts)`; redeploy with valid
passwords.

The passwords go to `chpasswd` on stdin only, then both accounts are expired (`chage -d 0`). If expiry fails, both
accounts are locked again. The unit runs before sshd and the Hub; the Hub unit cannot execute `vmtoolsd` or
`vmware-rpctool`.

> **Security note: passwords in OVF properties.** Masking only hides the values in the deploy form. vCenter keeps them,
> VMware supplies them again at every power-on, and any local process can read guestinfo. The guest overwrites its runtime
> copies with `consumed`, but it does not rewrite values delivered in `guestinfo.ovfEnv`. The forced change at first
> sign-in is what makes the stored values useless: change the OS `admin`, `root` and Hub `admin` passwords right after
> deployment, use passwords that are not used elsewhere, and restrict who can view the VM's properties in vCenter.

- `admin`: SSH (password) and console; member of `wheel`; no sudo (package removed).
- `root`: no SSH (`PermitRootLogin no`); reached by `su` from `wheel` or the console.
- SSH: TCP 22 in firewalld, `AllowUsers admin`, 3 tries, 30 s grace, no forwarding, tunnels or X11. Host keys are
  generated per VM on first start.

## First boot

- **Network:** the root-only `nova-hub-firstboot.service` reads the properties through a strict parser, writes the
  configuration atomically, activates the NetworkManager connection and adds TCP 8443 to that interface's firewalld zone.
  A failure restores the prior connection, hostname, timezone and chrony configuration and removes only the firewall rule
  it added. The unit runs once, has a 900-second timeout, no capabilities and restricted writable paths.
- **Host keys:** `nova-hub-keys.service` creates `/etc/nova-hub/keys/secrets-v1.key` and `transit-v1.key` once and never
  overwrites them. See [NOVA-HUB-LINUX-SECRETS.md](NOVA-HUB-LINUX-SECRETS.md).
- **Certificate:** `nova-hub-tls-init.service` creates a self-signed RSA 3072 certificate for one year when no live pair
  exists, with SANs for the FQDN, the short host name and the global IPv4 addresses. No key is included in the image.
- **Hub admin:** `nova-hub-accounts.service` writes only a PBKDF2-SHA256 hash of the OVF admin password to
  `/var/lib/nova-hub/admin-seed` (owner `nova-hub`, 0600). While the built-in admin has no password, the Hub applies the
  hash with a forced change, audits it as `ovf-deploy` and deletes the file. A seed found after setup is deleted unused.
- **Console:** `nova-hub-console.service` writes `/etc/issue.d/nova-hub.issue` before the login prompt. The first-boot
  result also goes to `guestinfo.novahub.status` (`ok` or `failed:<steps>`).

## Reset the Hub admin password

Over admin SSH, run `su -`, then:

```bash
/opt/nova-hub/current/venv/bin/python -m hhd.appliance.admin_password
```

It prompts twice without echo, passes the password on stdin to `python -m hhd --set-admin-password` as the `nova-hub`
account, clears a lockout and restarts the Hub, which ends existing sessions (`--no-restart` skips the restart). The
password rules match Windows. The password is never on a command line, in the environment, on disk or in a log. The change
is audited as `install-script`.

## Certificate

Settings > Certificate accepts an unencrypted PEM certificate and key. PFX files and the Windows certificate store are
available only on Windows. The Hub never writes the live pair itself:

1. The Hub checks that the certificate parses, names match the host, it is in validity, the EKU allows server
   authentication, and the key matches and has at least 2048 bits (warning below 3072). An untrusted chain is a warning. It
   then stages the pair (0600) and a request in `/var/lib/nova-hub/tls/requests`.
2. `nova-hub-tls.path` starts the root oneshot `nova-hub-tls.service`. It re-checks the text it will install, backs up the
   live pair to `/var/lib/nova-hub-tls/backups/<id>` (root only), installs `/etc/nova-hub/tls/hub-cert.pem` (0644) and
   `hub-key.pem` (0640 root:nova-hub), restarts the Hub and waits up to 60 s for the new certificate on 8443.
3. If it is not served in time, the backup is restored and confirmed (`rolledBack`). If the restore fails, the state is
   `failed` and the backup is kept.
4. An interrupted change is undone at the next worker start, including at boot.
5. The staged key and request are removed on every outcome.

Recovery over admin SSH (`su -`), for example when the live pair is damaged:

```bash
/opt/nova-hub/current/venv/bin/python -m hhd.appliance.tls_init --cert <cert.pem> --key <key.pem> --force
```

It applies the same checks, installs the pair atomically, starts the Hub and confirms the served thumbprint. Without
`--force` it refuses to replace an existing pair.

| STRIDE | Threat and control |
| --- | --- |
| Spoofing | Only a local Administrator can submit. The worker acts only on `request.json` in the Hub-owned requests folder and its own state. |
| Tampering | Staged files are 0600 in a 0700 folder. The worker installs the same text it checked, opens files without following symlinks, reads only regular files with a size cap and creates its files with `O_EXCL`. `/var/lib/nova-hub/tls` is `root:nova-hub` 0750, so the Hub cannot swap the requests folder. The Hub has no write access to the live pair. |
| Repudiation | `tls.change.requested` and `tls.change.failed` are audited with the requester, subject and thumbprint. The worker's outcome is in `status.json` and the journal. |
| Information disclosure | The private key moves over HTTPS, is held in memory and then briefly in the 0600 staged file. Backups are root-only. The local health probe does not verify the chain because it only compares the leaf thumbprint of the local listener and sends no data. |
| Denial of service | One change at a time. At most two restarts and two 60 s health waits per run, under a 900 s start timeout. |
| Elevation of privilege | The worker runs as root only for this job: `ProtectSystem=strict`, writable paths limited to `/etc/nova-hub/tls`, `/var/lib/nova-hub` and its state directory, three capabilities (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`), `NoNewPrivileges`, a system-call filter and `AF_UNIX`/`AF_INET` only. |

## Service logs

| Source | Where | In the support bundle |
| --- | --- | --- |
| Hub application log | `/var/log/nova-hub/helpdesk.log*` | Yes |
| Hub stdout / stderr | `/var/log/nova-hub-service/service-stdout.log`, `service-stderr.log` (logrotate 10 MB × 5) | Yes (newest 2 MB, scrubbed) |
| First boot, accounts, certificate worker | `journalctl -u nova-hub-firstboot -u nova-hub-accounts -u nova-hub-tls` (admin over SSH, then `su -`) | No |

The Hub account cannot read other units' logs. systemd opens the stdout and stderr files as root and follows symlinks, so
they are in a root-owned folder that the Hub cannot write to.

## Offline update

Over admin SSH (`su -`):

```bash
/opt/nova-hub/current/venv/bin/python -m hhd.appliance.update --archive <hub.tar.gz> --sha256 <hex> --version <x.y.z>
```

The archive is copied to a root-only temp file under `/opt/nova-hub/releases`, checked against the SHA-256 and extracted
from that copy (no absolute paths, `..`, devices or escaping links). The release is relabelled for SELinux, `current`
switches atomically and the service restarts. The health check calls `https://127.0.0.1:8443/api/health` and trusts only
`/etc/nova-hub/tls/hub-cert.pem`. On failure the service stops, `current` and `hub.db` are restored, and it restarts.

The release must contain `venv/bin/nova-hub`, which the Hub unit starts. The SHA-256 proves integrity, not origin: get the
archive and its hash from a trusted source.

## SELinux

The OS runs in enforcing mode. The module `deploy/appliance/selinux/nova_hub.te` / `.fc` is built and loaded during image
installation. The Hub's own domain, `nova_hub_t`, is **permissive**: its denials are logged, not enforced. List them with
`ausearch -m AVC,USER_AVC -ts boot -c nova-hub`.

| Path | Type |
| --- | --- |
| `/opt/nova-hub` | `nova_hub_opt_t` (read, map, execute) |
| `/opt/nova-hub/releases/*/venv/bin/nova-hub` | `nova_hub_exec_t` (entrypoint) |
| `/etc/nova-hub` | `nova_hub_conf_t` (read) |
| `/etc/nova-hub/tls` | `nova_hub_tls_t` (read) |
| `/etc/nova-hub/keys` | `nova_hub_keys_t` (systemd only, for `LoadCredential=`) |
| `/etc/nova-hub/smb` | `nova_hub_smb_t` (`mount.cifs` only) |
| `/var/lib/nova-hub` | `nova_hub_var_lib_t` (read/write) |
| `/var/log/nova-hub`, `/var/log/nova-hub-service` | `nova_hub_log_t` (Hub read/write, systemd append) |

Only `nova-hub.service` enters `nova_hub_t`, through `venv/bin/nova-hub`, a copy of the Python 3.12 interpreter. The root
oneshots run `venv/bin/python` and stay `unconfined_service_t`. The policy allows binding 8443, DNS and outbound TCP to
any port, because the targets are operator-configured; restrict them with the network firewall.

## Profile shares

DEM and FSLogix roots stay as UNC paths in Settings. Root mounts each share read-only (`add`, `remove`, `list`):

```bash
/opt/nova-hub/current/venv/bin/python -m hhd.appliance.share_mount add \\server\share --user DOMAIN\account
```

The password is prompted twice and stored in `/etc/nova-hub/smb/<server>--<share>.cred` (0600 root; the Hub cannot read
it). Use a read-only AD account. The share is mounted at `/mnt/nova-hub/<server>/<share>` with
`ro,soft,nosuid,nodev,noexec`, SMB 3.1.1 `seal`, files 0440 and folders 0550 owned by `nova-hub`. A failed mount removes
the entry and the file. The Hub maps `\\server\share\...` onto the mount, refuses paths outside it and treats an unmounted
share as unreachable. FSLogix lock state shows as unknown; open-file diagnosis and the FSLogix check and close actions need
the Windows Hub.

## Events DB

The appliance reads the Horizon Events database directly with SELECT-only, read-only, always-rolled-back transactions. Use
a SQL login credential set (Windows integrated sign-in and `DOMAIN\user` need the Windows Hub) and enter the server as
`host`, `host,port` or `host\instance`, with the name on the SQL Server certificate. The connection is TLS 1.2 and the
certificate and host name are validated against `/etc/pki/tls/certs/ca-bundle.crt`; a server without encryption fails. For
an internal CA, as root:

```bash
cp corp-root.pem /etc/pki/ca-trust/source/anchors/ && update-ca-trust
```

## Entra ID sign-in

The sign-in client certificate is a PEM pair under `/etc/nova-hub/entra` (folder 0750 root:nova-hub, `sso-cert.pem` 0644,
`sso-key.pem` 0640 root:nova-hub), separate from the push-target key. As root:

- `/opt/nova-hub/current/venv/bin/python -m hhd.appliance.entra_cert --generate`: creates an RSA 3072 key and a 2-year
  self-signed client certificate. Upload the printed certificate to the Entra app registration.
- `/opt/nova-hub/current/venv/bin/python -m hhd.appliance.entra_cert --cert cert.pem --key key.pem`: imports an existing
  unencrypted pair (RSA 2048 or larger, matching key, not expired).

Add `--force` to replace a pair. The command prints the certificate thumbprint for Settings > Access control > Microsoft
Entra ID; it must match the installed certificate. The Hub refuses a symlink or a key file readable by other users.

## Build the appliance

| File | Role |
| --- | --- |
| `deploy/appliance/Validate-NovaHubAppliance.ps1` | Preflight. Any problem stops the build. |
| `deploy/appliance/Build-NovaHubAppliance.ps1` | Runs the preflight, refuses an existing output folder, runs Packer, adds the OVF properties and writes the OVA. An export whose OS disk is under 300 MB is rejected and its folder renamed `-FAILED`. |
| `deploy/appliance/approved-sources.json` | ISO name and SHA-256, tool versions and the vCenter build allowlist. |
| `deploy/appliance/packer/nova-hub-rocky10.pkr.hcl` | `vsphere-iso` template: EFI Secure Boot, TLS verification on, no guest communicator, OVF export with SHA-256 manifest. The build VM and uploaded ISOs are removed after export. |
| `deploy/appliance/kickstart/ks.cfg` | Unattended install from the DVD ISO plus the OEMDRV disc. Verifies the payload hash, installs the locked wheels offline with `--require-hashes`, locks `admin` and `root`, enables the services and powers off. |

### Payload

Run on the build machine, from the repository root:

1. Download the wheels for every pin in `backend/requirements.txt` except `colorama`, then audit them with `pip-audit`:

   ```text
   pip download --only-binary=:all: --platform manylinux2014_x86_64 --platform manylinux_2_28_x86_64 --python-version 3.12 --implementation cp -d <wheelhouse> -r <requirements without colorama>
   ```

2. Write the lock. Sdists, wheels for other platforms and unpinned lines are refused:
   `python deploy/tools/build_appliance_payload.py lock --wheelhouse <wheelhouse> --out <requirements.lock>`
3. Run `npm run build` in `web/`.
4. Build the archive. The version must equal the one in `backend/hhd/context.py`:
   `python deploy/tools/build_appliance_payload.py build --version <x.y.z> --web-dist web/dist --wheelhouse <wheelhouse> --lock <requirements.lock> --out <folder>`

`nova-hub-payload.tar.gz` holds `VERSION`, `requirements.lock`, `app/` and `wheelhouse/`. The same input gives the same
bytes. The payload's `requirements.lock` must match `deploy/appliance/requirements.lock`, which the preflight scans.

### Image

The preflight needs:

- The Rocky Linux 10 DVD ISO, Packer, the Packer vSphere plugin and the dependency scanner in the versions recorded in
  `approved-sources.json`.
- `xorriso`, `mkisofs` or `oscdimg` on PATH.
- A dependency lock that passes the scanner with no findings.
- A vCenter that is in the build allowlist.
- The environment variables `HHD_PACKER_VSPHERE_SERVER`, `HHD_PACKER_VSPHERE_USERNAME`,
  `HHD_PACKER_VSPHERE_PASSWORD_FILE`, `HHD_PACKER_VSPHERE_DATACENTER`, `HHD_PACKER_VSPHERE_DATASTORE`,
  `HHD_PACKER_VSPHERE_CLUSTER` and `HHD_PACKER_VSPHERE_NETWORK`.

```powershell
.\deploy\appliance\Build-NovaHubAppliance.ps1 -RockyIso <iso> -HubPayload <folder>\nova-hub-payload.tar.gz -OutputDirectory <new-folder> -Version <x.y.z>
```

The OVF step adds the nine properties above, turns on the `com.vmware.guestInfo` transport and updates the SHA-256
manifest. The OVA step re-checks every file against the manifest and writes `nova-hub-<version>.ova`. The build VM name is
`nova-hub-build` (`-BuildVmName` changes it). The image and payload are not signed; distribute them with their hashes.

## Security boundary

- **Spoofing:** no default account. Passwords come from the masked deploy-time properties and must change at first
  sign-in. Web first-run setup answers localhost only.
- **Tampering:** the Rocky ISO, Hub payload, locked wheels and OVF files are SHA-256 verified.
- **Repudiation:** first boot and updates are journaled; administrator actions in the Hub are audited.
- **Information disclosure:** the runtime is non-root. Secrets use AES-256-GCM with a root-provisioned host key; there is no
  plaintext fallback.
- **Denial of service:** the service has memory, task and file limits; collectors are bounded and service logs are rotated.
- **Elevation of privilege:** provisioning runs in root-owned oneshot units. The runtime has no sudo rights and cannot
  modify its executable tree.
