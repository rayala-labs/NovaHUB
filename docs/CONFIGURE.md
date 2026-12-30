# Configure Nova Hub

**Author:** Kaveen Rayala

After install, sign in as `admin` and onboard Horizon in this order: **credential set → Connection Servers → UAGs** (then vCenters as needed). Screenshots use the dark theme with sample data.

Related: [INSTALL.md](INSTALL.md) · [MONITORING-TEAMS.md](MONITORING-TEAMS.md) · [APP-ROLES.md](APP-ROLES.md) · [ALARMS.md](ALARMS.md)

## What you configure

| Area | Where | Purpose |
| --- | --- | --- |
| Credential sets | Settings › Monitored components › Credential sets | Shared accounts first; secrets stay DPAPI-encrypted |
| Environments | Settings › Monitored components › Horizon environments | Named Env scopes (for example Prod, Lab, DR) |
| Connection Servers | same › Horizon environments | Horizon brokers the Hub polls (read-only) |
| UAGs / vCenters | same › UAGs / vCenters | Gateways and vSphere for health and capacity |
| Access control | Settings › Access control | Local users, roles, directory groups, Entra ID |
| Teams alerts | Monitoring › Configuration › Teams | Webhooks; Teams is the only alert channel |
| Thresholds | Settings › Alarms | Warn / critical cut-offs for Hub alarms |

## 1. Open the Hub

Browse to `https://<hub-host>:<port>/` (default HTTPS port from setup). Sign in as `admin` with the password set during install (or reset with `Set-NovaHubAdminPassword.ps1` on the server).

After Connection Servers are onboarded and the poller has a first good read, the Dashboard shows Session Flow, infrastructure health, and activity:

Configured items stay listed when unreachable (last-good + age).

## 2. Add credential sets first

Open **Settings › Monitored components › Credential sets**.

1. **+ Add account** for the read-only Horizon service account (domain\user + password).
2. Optionally add a separate account for UAG admin API or vCenter read.
3. Confirm **Secret** shows **Saved** (never shown again in the UI).

Assign these sets to components in the next steps — do not paste passwords into each Connection Server row.

![Credential sets with a saved Horizon read-only account](configure/images/02-credential-sets.png)

## 3. Add Connection Servers

Open **Settings › Monitored components › Horizon environments**.

1. Create environments that match how you operate (for example Prod, Lab, DR) when prompted on the first server.
2. **+ Add connection server** for each broker URL (HTTPS).
3. Assign the **credential set** from step 2.
4. Set **Primary** / inventory and health intervals; leave Secondary / failover at defaults unless you pin a collector.
5. **Test** each row (one read-only GET).

## 4. Add UAGs (and vCenters)

Open **Settings › Monitored components › UAGs**.

1. **+ Add UAG** with the admin URL (typically `:9443`).
2. Assign a credential set (UAG monitoring account when you have one).
3. Set Pod / Env to match your environment; **Test**.

Repeat for **vCenters**, **Events DB**, and optional **Dell OME** / **Relays** as needed. Export CSV/JSON for backup; Import supports Preview first.

## 5. Access control

**Settings › Access control**:

| Tab | Action |
| --- | --- |
| Users | Enable built-in roles or add local operators; first sign-in can force a password change |
| Roles | Administrator, Viewer, Service Desk (see APP-ROLES.md) |
| Domains & groups | Map AD groups to Hub roles |
| Microsoft Entra ID | Optional OIDC (certificate client auth) |
| Lockouts / Audit log | Unlock after failed sign-ins; review setup and sign-in events |

![Access control with local users](configure/images/07-settings-access.png)

## 6. Monitoring and Teams

**Monitoring › Configuration**:

1. **Connection** — turn on **Teams notifications**. Master **Enable alerting** stays off until webhooks and components are ready.
2. **Teams** — add named Incoming Webhook URLs (HTTPS only; stored encrypted).
3. **Components** — set which health tiles post to which webhooks and minimum severity.
4. Use **Dry run** / staging before enabling live send.

![Monitoring configuration — Teams webhooks](configure/images/04-monitoring-teams-connection.png)

Status and Environment Health reflect the last scored poll:

![Monitoring status with component tiles](configure/images/05-monitoring-status.png)

Maintenance windows are local: they mute Teams for a component and are not published anywhere else.

## 7. Alarms and thresholds

**Settings › Alarms** (thresholds / checks) and **Alarms** in the sidebar:

- Tune free-desktop, datastore, certificate, and similar cut-offs.
- Ack with a note; export CSV when needed.
- Alarm Teams rules are separate from Monitoring component cards (same webhook list).

## 8. Quick checklist

- [ ] `admin` can sign in; certificate trusted or exception documented
- [ ] At least one **credential set** saved
- [ ] At least one Connection Server Test succeeds
- [ ] Env filter lists your environments; pods inherit Env
- [ ] UAGs / vCenters Test succeed where used
- [ ] Teams webhook Test succeeds; Sending stays Off until ready
- [ ] Viewer / Service Desk accounts behave per APP-ROLES.md
- [ ] Backup & restore dry-run OK; Support bundle downloads for an admin

## Demo data (optional)

On a test machine without Horizon, you can load sample data to explore the UI:

1. Set `HHD_DEMO_DB` to the test Hub's `hub.db` path (under the data folder) and run `python deploy/tools/seed_demo_data.py`.
   A database with real components or credential sets is refused.
2. Place an empty marker file `demo-data.on` beside `hub.db` or in the folder above it.
3. Restart the `NovaHub` service.

Remove `demo-data.on` and clear seeded components before connecting the Hub to a real environment.
