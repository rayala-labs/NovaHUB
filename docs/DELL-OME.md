# Dell OpenManage Enterprise

**Author:** Kaveen Rayala

Read-only REST against each saved OME. Settings > Monitored components > Dell OME holds up to eight. Each OME is assigned to an environment, and a pod is read only from the OME of its own environment. Each row has its own https address and credential set. The password stays in that credential set. It is not stored in the OME snapshot or written in the log.

The read runs at most once per interval (default 4 minutes), after the Horizon poll has the ESXi list. It does not call the Connection Servers.

## What is read

`POST /api/SessionService/Sessions` with `SessionType: API`, then `GET /api/DeviceService/Devices` for servers (`Type eq 1000`), then `GET /api/DeviceService/Devices({id})/InventoryDetails` only for a server that matches a Horizon ESXi host. The session is deleted at the end.

Kept per host: name, service tag, model, OME status, power, connection, iDRAC address, and firmware rows (BIOS, iDRAC, NIC, RAID and the rest, 40 at most).

## How it lines up with Horizon

Match order: vCenter service tag (`hardware.systemInfo.serialNumber`) to the OME identifier, then the host FQDN, then one short-name hit. A host OME does not know stays on the Horizon list as "No match".

The ESXi host page Firmware tab shows Horizon status, vCenter hardware and Dell OME status on one table, then the firmware inventory. The iDRAC link uses the OME address. If OME has no iDRAC address, the vCenter template link is used when that template is set.

History `esxi:<host>:ome` is 0 OK, 1 warning, 2 critical. One alarm, `esxi-host:ome`, when the OME status is warning or critical.

## Threat model

- Spoofing. The Hub signs in with the saved account. TLS verification stays on. A refused sign-in does not include the password.
- Tampering. Calls are HTTPS with redirects off. A next-page link is followed only when it is https on the same OME host and under `/api/`.
- Repudiation. A failed read is a warning with the error text, not the password or the session token. Saving the setting is audited as `dellome.update`.
- Information disclosure. Signed-in Hub users see service tag, iDRAC address and firmware versions. The snapshot file has no password and no session token.
- Denial of service. One device list per interval, inventory only for matched hosts, 20 MB cap, 5 to 60 second timeout. It does not call the Connection Servers.
- Elevation. Session create, device read, inventory read, session delete. No jobs, no device updates, no firmware push. The account should be read-only in OME.

## Test connection and View & trust

- Test connection signs in with the form's address and credential set, lists the servers, signs out. It saves nothing and reads no inventory.
- A certificate the Hub does not trust reads as `Certificate not trusted: <reason>`, the same wording as the component dialogs. Nothing is accepted automatically.
- View & trust reads the certificate the OME presents (handshake only, no request sent) and shows subject, issuer, validity, SHA-256 and why normal checks fail.
- Trusting needs the operator to tick "I checked the fingerprint with the server owner". The server re-reads the certificate and refuses (409) if it is not the one reviewed. It then pins that SHA-256 for that host only, audited as `dellome.cert.trust`.
- A pin is kept only while the address host is unchanged. The browser cannot set a pin. Remove trust is audited as `dellome.cert.untrust`.
- Pins join the same TLS trust set the components use. Certificate verification stays on.

Security controls:

- Spoofing. A pin is exact SHA-256 of one leaf certificate. A different certificate fails until trusted again.
- Tampering. Pins are stored in the Hub settings with the OME list. Changing the host clears the pin.
- Repudiation. Test, trust and remove trust are audited with the signed-in name.
- Information disclosure. No password, token or private key is sent to the browser. The certificate view shows public fields only.
- Denial of service. One TLS handshake per View & trust click; one test read per click.
- Elevation. Trust and test need the component write permission. A reviewer must tick the fingerprint box.

## Limits

The Hub does not look up warranties, check firmware baselines or push updates.
