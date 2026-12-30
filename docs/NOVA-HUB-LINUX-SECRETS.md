# Nova Hub Linux credential store

**Author:** Kaveen Rayala

The Rocky Linux appliance stores credentials encrypted with AES-256-GCM. The keys are root-owned files created at first
boot and passed to the Hub with systemd `LoadCredential=`. The implementation is `hhd/security/linux_secrets.py`; it
offers the same protector interface as Windows DPAPI, so the rest of the Hub works the same on both platforms.

## What it protects

| Area | File |
| --- | --- |
| Component and credential-set passwords | `hhd/monitoring/service.py`, `hhd/context.py`, `hhd/monitoring/directory.py` |
| Notification webhooks / API keys | `hhd/notify/hub.py` |
| Dell OME | `hhd/reach/dell_ome.py` |
| Relay HMAC keys and queue | `hhd/relay/store.py`, `hhd/relay/state.py` |
| Remote read credential | `hhd/remoteread.py` |
| Per-user Horizon broker cache | `hhd/horizon/user_broker.py` |
| Backup restore staging, HA pair key and replica secrets | `hhd/backup.py`, `hhd/ha.py` |

The DPAPI password files read by `hhd/monitoring/uag.py` and `hhd/reach/alarms.py` are Windows-only. Use credential sets
on the appliance.

## Keys

- Two 32-byte keys from the OS random source, one per purpose: `secrets` (stored credentials) and `transit`
  (backup-restore staging, HA pair key and replica secrets). No key is derived from a constant, hostname or machine-id.
- The root oneshot `nova-hub-keys.service` creates them once, before `nova-hub.service`:
  `/etc/nova-hub/keys/<purpose>-v<N>.key`, owner `root:root`, mode `0400`, directory `0700`, SELinux type
  `nova_hub_keys_t`. Existing keys are never overwritten.
- The Hub gets them through `LoadCredential=secrets-v1:/etc/nova-hub/keys/secrets-v1.key` (and `transit-v1`). systemd
  places them in `$CREDENTIALS_DIRECTORY`, readable only by the service. The Hub cannot read `/etc/nova-hub/keys` and
  cannot create or replace a key.
- A missing, wrong-size or world-readable key makes secret storage unavailable with a reason. The Hub still starts and
  refuses to save secrets; there is no plaintext fallback.
- There is no key rotation command.

## Blob format

```
"HHS1" | key version (1 byte) | nonce (12 bytes, random) | AES-256-GCM ciphertext + 16-byte tag
AAD = "NovaHub.Secret.v1" (transit: "NovaHub.Transit.v1")
```

- Encryption uses `cryptography.hazmat.primitives.ciphers.aead.AESGCM` only.
- Reading a stored credential returns nothing on any error (wrong prefix, unknown version, tag failure). Saving fails
  when the key is unavailable. The value, key and blob are never logged.

## Backup packages

`.hubbackup` format 2 is scrypt plus AES-256-GCM with a random 96-bit nonce per package and the magic bytes as associated
data. Format 1 packages (HMAC-SHA256 counter stream, encrypt-then-MAC) can still be restored. A Hub that does not support
a package's `formatVersion` refuses it.

## Moving credentials

- Windows to the appliance: passphrase backup only. DPAPI blobs are not readable on Linux.
- Appliance to appliance: passphrase backup, or an HA replica, which uses the transit key of the receiving appliance.
- A VM snapshot or clone copies key and ciphertext together. Treat VM backups and datastore access as credential access,
  and deploy a second appliance from the OVA instead of cloning a configured one.

## Threat model (STRIDE)

| Threat | Risk | Control |
| --- | --- | --- |
| Spoofing | Another local process reads the key | Key file is root `0400`; the service copy is only in its private credentials directory; the appliance runs no other network service besides sshd (admin only). |
| Tampering | Ciphertext in `hub.db` edited or swapped between rows | The GCM tag rejects edits. A swap between two secrets is not detected (no per-row associated data); it needs write access to the database. |
| Tampering | Runtime replaces the key | The Hub is non-root with read-only `/etc`; only the root key service writes keys, and it never overwrites. |
| Repudiation | Secret change without audit | Component, notification and Relay changes are written to the audit log. |
| Information disclosure | Key or plaintext in logs, support bundle, backup or errors | The support bundle does not include the keys. Backups carry secrets re-encrypted under the passphrase, never the key. Error messages do not contain secret values. |
| Information disclosure | `root` compromise | Out of scope: root can read the key, as SYSTEM can with DPAPI. Mitigated by admin-only SSH, the forced password change and no sudo. |
| Information disclosure | VM clone, snapshot or datastore copy | The key travels with the disk. Restrict access to VM backups and datastores. |
| Denial of service | Key lost or corrupt | The Hub starts with secret storage unavailable. The key service never regenerates over an existing file, even a corrupt one. Restoring a passphrase backup re-encrypts under the current key. |
| Elevation of privilege | Key service abused | Oneshot with no input, no network and fixed paths; it writes only under `/etc/nova-hub/keys`. |
