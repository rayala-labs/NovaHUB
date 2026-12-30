# Nutanix Prism Central and AHV

**Author:** Kaveen Rayala

Read-only HTTPS GET against each saved Prism Central. Add one in Settings > Monitored components > Prism Central with its address (port 9440), environment and credential set. The pages are under Infrastructure > Nutanix. Prism Element is not read directly: register the cluster in Prism Central.

The read has its own background job and runs at most once per interval for each Prism Central (default 4 minutes, 60 to 3600 seconds). It does not call the Connection Servers. Opening a page shows stored data and never calls Prism Central.

## Requirements

- Prism Central pc.2024.3 or later (v4 API).
- A Prism Central account with the Prism Viewer role. Local and directory accounts both work. API keys are not supported.
- TCP 9440 from the Hub to Prism Central.

## What is read

| Data | Path under `/api` |
|---|---|
| Clusters | `clustermgmt/v4.0/config/clusters` |
| AHV hosts | `clustermgmt/v4.0/config/hosts` |
| Storage containers | `clustermgmt/v4.0/config/storage-containers` |
| CPU, memory, storage, latency, IOPS | `clustermgmt/v4.0/stats/...` |
| VMs | `vmm/v4.0/ahv/config/vms` |
| Unresolved alerts | `monitoring/v4.0/serviceability/alerts` |

Clusters and hosts must answer for a read to count. When VMs, storage or alerts can't be read, the last good rows stay and the page says which list failed.

A Prism Central that stops answering stays on the pages with its last good rows and their age. The last good answer is kept under `<DataDir>\nutanix`, so a restart keeps it.

## Alarms

| Check | Level |
|---|---|
| Prism Central not reachable, or sign-in refused | Critical |
| Cluster not available | Critical |
| Cluster fault tolerance below what is configured | Warning |
| Cluster or container storage below the datastore free-space threshold | Warning; Critical below half of it |
| AHV host disconnected or degraded | Critical |
| AHV host CPU or memory high for the sustained number of reads | Warning or Critical, server thresholds |
| Critical Prism alert that nobody acknowledged in Prism | Critical |

A host in maintenance shows as Maintenance and raises no alarm. Each check can be turned off in Settings > Alarms. Teams has one Nutanix rule for all of them.

## Threat model

- Spoofing. The Hub signs in with the saved account over verified TLS (system store, CA bundle, or a certificate trusted with View & trust). The shared Monitoring account is never tried.
- Tampering. HTTPS only, redirects off, so the account goes only to the saved address. Ids from an answer are checked before they are used in a path. Alert and VM text is shown as text, never as markup.
- Repudiation. Saving the setting, Read now and Test are audited with the signed-in name. A failed read is logged with the error text.
- Information disclosure. Users who can view infrastructure see host names, addresses, serial numbers, VM names and alert text. The password is not in the snapshot file, the log or the browser.
- Denial of service. One pass per interval, six requests at a time, 100 rows per page, 20 MB per answer, 5 to 60 second timeout, and a limit on the whole pass. Reads stop after 10 refused sign-ins until the credential changes or someone uses Read now, so an account is not locked out by retries.
- Elevation. GET only: no power, migration, snapshot or configuration calls. Settings and Read now need the component write permission.

## Limits

- Up to 20,000 rows per list, and usage for up to 1,000 hosts and 1,000 containers per Prism Central. The page says when a list was cut.
- Relay collection does not cover Nutanix. The Hub must reach Prism Central itself.
- Nutanix servers are not in the sidebar tree and have no detail page of their own.
- Tested with simulated Prism Central answers built from the published v4 API, not yet with a live Prism Central.
