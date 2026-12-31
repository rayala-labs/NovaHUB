# Nova Hub

Nova Hub is an on-premises diagnostics, operations and support platform for Omnissa Horizon. It combines infrastructure health, session diagnostics, Help Desk workflows, capacity insights, alerting, reporting and integration management in one application.

Horizon and Unified Access Gateway collection is read-only by default. Optional support actions require both an assigned action role and explicit feature enablement. Actions use the operator's own Horizon credentials, never the monitoring account, and are written to the Hub audit log.

<img width="320" height="203" alt="nova-hub-home-light" src="https://github.com/user-attachments/assets/04fc1c2b-d8b9-45ee-9348-986145193406" />    <img width="320" height="203" alt="image" src="https://github.com/user-attachments/assets/0d2fe605-618a-49ce-9cda-3b6243db98aa" />



## What it covers

| Area | Capabilities |
| --- | --- |
| **Dashboard / My dashboards** | Overview with Session flow (clients › session state › pods, click-through) and Env/Pod-scoped alarms; personal KPI, trend, Top N, bar, donut, alarm, status, Critical Pools, and stored Experience Score/correlation percentile widgets from stored Hub data only (no live Horizon calls) |
| **Alarms** | Active / Recent; Infra vs Pools scope; Act now / Today / Config queues; thresholds; ack + note; Teams |
| **Reports** | License, peak usage, unique users, UAG, user activity with **Idle machines**, hardware, capacity with N+1/p95 what-if, availability, **Pool Usage** (one desktop pool or global desktop pool), **Certificates & Licenses** |
| **Overview** | Directory & services, clients & protocols, logon timing, **Critical Pools**, and the wall-screen **Capacity Wall** |
| **Infrastructure** | vCenters, clusters, ESXi, datastores, Connection Servers, UAGs — configured items stay listed when unreachable (last-good + age) |
| **Environment** | Pods, pools, farms, entitled groups, RDS hosts, apps, machines, global desktops/apps, DEM, FSLogix |
| **Operations** | Environment health, components, schedules, maintenance windows, health rules, component history and continuous test integrations |
| **Help Desk** | User / session / machine lookup, seven-day stored user timeline with explicit Horizon Refresh, full session evidence chain (User › Session › VM › ESXi › Datastore › UAG › CS › FSLogix), cached stage-by-stage Timing Profiler logon evidence, sourced client/last-mile evidence without inferring Wi-Fi, ISP or proxy faults, explainable Experience Score and deterministic likely-cause hints, timestamped Blast/PCoIP metrics (RTT, API-supplied jitter, directional loss/bandwidth, FPS, codec), and ScreenConnect Join/Backstage/tabs; operator actions with the admin's own Horizon login + Action log, role-gated (actions flag off by default) |
| **About** | Product info, **Health** (poller, database, disk, Monitoring / LoginVSI, event-loop delay, slowest requests), operator guide, Hub REST catalog + try helper; Updates when configured |
| **Settings** | Monitored components (CS with **Certificates** accept-by-thumbprint for VIP certificates, UAG, vCenter, Events DB, Dell OME, push targets), access control, backup/restore + data retention + **Support bundle** (admin zip of logs and masked settings), certificate |

The header search uses a permission-aware local index of current sessions, users, VMs, pools, IPs, UAGs and configured infrastructure. It honors Env/Pod scope and does not fan out to Connection Servers.

List tables virtualize Show All above 200 rows; filter, sort and export still cover the full result.

<img width="320" height="250" alt="nova-hub-home-dark-full" src="https://github.com/user-attachments/assets/9e385b40-f645-4726-9911-f047408102ae" />
<img width="320" height="240" alt="image" src="https://github.com/user-attachments/assets/2a7c9c68-3a5a-4c8a-8bc9-6c37b6a13533" />
<img width="320" height="235" alt="image" src="https://github.com/user-attachments/assets/96de59f5-2f7e-471c-af07-693d9f19abac" />
<img width="320" height="180" alt="image" src="https://github.com/user-attachments/assets/ad45856f-4249-40fe-a4ac-a78893a3a13a" />
<img width="320" height="180" alt="image" src="https://github.com/user-attachments/assets/74097144-c0af-487a-bb68-c2c37fe97f78" />
<img width="320" height="180" alt="image" src="https://github.com/user-attachments/assets/81154284-be80-4e7f-ac6b-5e6ddf6eda86" />
<img width="320" height="403" alt="image" src="https://github.com/user-attachments/assets/a6bdc4f6-3afe-4908-a9c0-ac8d66e0da18" />






## Layout

| Path | What |
| --- | --- |
| `backend/hhd/` | Python 3.12 FastAPI app (`python -m hhd serve`): Horizon client, poll engine, health and capacity views, Monitoring/Teams, dashboards, security, Windows service host |
| `backend/collectors/` | PowerShell helpers (AD, DC discovery, SID names, SMB open files, TLS cert) |
| `web/` | React 19 + Vite 6 + TypeScript SPA |
| `deploy/` | Offline installer (`NovaHub-Setup-<ver>.exe`), package build, upgrade/uninstall, backup/restore, credentials, TLS |
| `mcp/` | Optional read-only MCP server over the same HTTP API |
| `docs/` | Install, configure, roles, alarms, Monitoring/Teams, integrations, appliance |

## Build requirements

- Python 3.12
- Node.js 20 or later
- Windows Server for the Windows installer and service-host build

## Developer quick start

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-service.txt
.\.venv\Scripts\python.exe -m hhd serve --port 5188
```

```powershell
cd web
npm ci
npm run dev        # http://localhost:5173 → proxies /api to :5188
```

## Deployment

Nova Hub is distributed as an offline Windows installer and ZIP package. Run `NovaHub-Setup-<version>.exe` from an elevated session, or use `Setup.cmd -Silent` for managed deployment. Setup prompts for the data location, HTTPS port, certificate and firewall scope; upgrades retain the installed configuration.

Install guide: [docs/INSTALL.md](docs/INSTALL.md). Configure (with screenshots): [docs/CONFIGURE.md](docs/CONFIGURE.md). Full reference: [docs/INSTALL-WindowsServer.md](docs/INSTALL-WindowsServer.md). Roles: [docs/APP-ROLES.md](docs/APP-ROLES.md).

## Security

- Service credentials are protected with Windows DPAPI and are never returned by the API.
- Microsoft Entra ID uses OIDC authorization code flow with PKCE and certificate-based client authentication.
- Local and directory sign-in remain available for recovery and controlled deployments.
- Administrative mutations are role-gated and audited.
- Help Desk actions are disabled by default.

## Tests

Python 3.12 with `backend/requirements.txt` installed, and Node 20 or later. No other packages are needed.

```text
python -m unittest discover -s backend/tests -t backend
cd mcp && npm ci && npm test
```


## License

Copyright 2026 The Nova Hub Authors. Nova Hub is source-available under the [Apache License 2.0 with the Commons Clause](LICENSE).

- You may use it, including inside a company, and change and share it.
- You may not sell it, or charge for a product or service whose value comes entirely or substantially from it.
- Copies and forks you share must keep the [LICENSE](LICENSE), the copyright notices and the credit in [NOTICE](NOTICE), and mark the files you changed.

This is a summary; the LICENSE file applies. Third-party packages keep their own licenses.
