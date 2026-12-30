# vCenter direct read

**Author:** Kaveen Rayala

Read-only vSphere SOAP and appliance health on each onboarded vCenter. One read per vCenter every 4 minutes (minimum 60 seconds), shared by every pod. No extra Connection Server calls. Off by default.

## What is read

HostSystem: name, cluster, connection, power, maintenance, overall status, boot time, uptime, CPU cores, CPU Hz, CPU used MHz, memory bytes, memory used MB, VM count, model, vendor, ESXi version and build, vmk0 management IP, numeric hardware sensors (name, health, reading).

ClusterComputeResource: name, HA enabled, DRS enabled.

Service content about: vCenter name, version, build.

vCenter Server Appliance REST: health items, uptime, storage partitions, services, and CPU / memory statistics, with the same account. A failed appliance read does not affect the host and cluster read.

## What is not read

No tasks, no writes, no guest operations, no per-VM performance, no datastore latency. Hosts that Horizon does not already list are not added.

## How it lines up with Horizon

Horizon `GET /rest/monitor/v5/virtual-centers` still builds the ESXi list. The vCenter read matches a host by name.

- The host page CPU %, Memory % and VMs are the vCenter numbers when a read exists. The sub-label is `vCenter`.
- The same page keeps the Horizon numbers as `CPU % (Horizon)`, `Memory % (Horizon)` and `VMs (Horizon)`.
- Connection state stays the Horizon value. `Connection (vCenter)`, `Power` and `Maintenance` are separate rows.
- Hardware sensors, model, management IP, cluster HA / DRS and the iDRAC link come only from vCenter.
- A failed read keeps the last good vCenter answer and shows its age plus the error. The host stays on the list.

## History

`esxi:<host>:cpu`, `esxi:<host>:mem` and `esxi:<host>:vms` keep recording the number on the page (vCenter when a read exists, otherwise Horizon). `esxi:<host>:hw` records hardware: 0 OK, 1 warning, 2 critical. Snapshots of the last good read are files under `<DataDir>\vcenter-direct\`. They hold no password.

## Alarms

One alarm per host, `esxi-host:hardware`, at the worst sensor (warning or critical). Existing CPU and memory alarms still use the sustained thresholds (80 / 90, 3 samples) on the number on the page.

## iDRAC

`Reach:VCenterDirect:IdracUrlTemplate`. `{short}` is the first label of the host name, lowercased. `{name}` is the FQDN, lowercased. https only. Empty template means no link. Example: `https://{short}-idrac.corp.example.test`.

## Enable vCenter direct read

In **Settings › Monitored components › vCenters › vCenter read**, tick On and click Save, then Read now. You need `monitoring.components.write`. The saved setting overrides `appsettings`, and every Save and Read now is written to the audit log (`vcenterdirect.update`, `vcenterdirect.read`). No restart is needed. Read now does one read-only pass of each monitored vCenter, the same read as the timer, so it adds no Connection Server load.

The read uses the credential set saved on the vCenter component. This setting does not take a password.

Until a setting is saved in the app, the Hub uses the configuration file. Add the following to `<DataDir>\appsettings.Local.json`:

```json
"Reach": { "VCenterDirect": { "Enabled": true, "ReadIntervalSeconds": 240, "TimeoutSeconds": 20, "IdracUrlTemplate": "" } }
```

Restart the `NovaHub` service after the edit. The first numbers show after the next read (within 4 minutes) and the next Horizon poll.

## Threat model

- Spoofing. The Hub signs in with the saved read-only account. TLS verification stays on (system store, CA bundle, or a pinned leaf). A bad password is reported as "Sign-in refused" and the password is not logged.
- Tampering. SOAP is HTTPS. The snapshot file is local to the data directory. A changed file can only change what the Hub displays until the next good read.
- Repudiation. A failed read is a warning in the Hub log with the vCenter host name and the error, not the password.
- Information disclosure. The page shows host hardware, management IP and sensor names to signed-in Hub users. The snapshot has no password. The iDRAC link is only the URL.
- Denial of service. One read per vCenter per interval, 20 second timeout, 20 MB answer cap. It does not call the Connection Servers.
- Elevation. SOAP login, property read, view create, view destroy, logout, and read-only appliance REST. No tasks and no guest operations. The account should be read-only in vCenter.
