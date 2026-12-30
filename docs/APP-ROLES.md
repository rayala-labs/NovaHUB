# App sign-in, roles and users

**Author:** Kaveen Rayala

Nova Hub has its own sign-in. It decides who you are in the app and what the UI and API let you do. Sign in with a local
account (for example `admin`), as `DOMAIN\username` when domain sign-in is on, or with Microsoft Entra ID when it is enabled.

There is no separate Horizon sign-in. The Hub reads Horizon with the read-only service accounts saved as credential sets.
Help Desk actions run with the operator's own Horizon login, so a Nova Hub role never gives anyone more Horizon rights than
their Horizon account has. See [HELPDESK-ACTIONS.md](HELPDESK-ACTIONS.md).

## Built-in roles and accounts

| Role | What it can do | Editable |
|---|---|---|
| **Administrator** | Everything (all permissions below) | No |
| **Viewer** | Read-only: Help Desk pages, infrastructure, capacity, session insights, alarms, monitoring settings (view), Relay status | No |
| **Service Desk** | Help Desk pages and actions, with the environment status banner | No |
| Custom roles | Any mix of the permissions below, built in Settings > Access control > Roles | Yes |

| Account | Notes |
|---|---|
| `admin` | Administrator. Has no password until setup. Can't be deleted, disabled or moved off Administrator. |
| `viewer` | Viewer. Disabled with no password until an admin sets one (it must then be changed at first sign-in). |

There are **no hard-coded passwords**. The admin password is set one of two ways:

- **First-run setup screen.** Until admin has a password, every page shows "Finish setup". By default it only works from
  the server itself (`http://localhost:...`; `HelpDesk:AppAuth:SetupFromLocalhostOnly`).
- **Install script.** `deploy\Set-NovaHubAdminPassword.ps1` (elevated) prompts twice and pipes the password to
  `python -m hhd --set-admin-password`. It also resets a lost admin password and clears an admin lockout.

## Permissions

| Permission | Label | Covers |
|---|---|---|
| `helpdesk.read` | View Help Desk pages | All `GET /api/...` Help Desk views, AD health probe |
| `helpdesk.actions` | Run session and machine actions | Every other POST/PUT/DELETE outside settings: disconnect, log off, reset, message, end process, machine reset/recover/restart/rebuild, maintenance, unassign, ScreenConnect. Horizon actions run with the operator's own login (Unlock, 15 min idle), never the service account; see [HELPDESK-ACTIONS.md](HELPDESK-ACTIONS.md) |
| `settings.write` | Change Help Desk settings | `POST/PUT/DELETE /api/settings/*` (shares.json, CPA overrides, ScreenConnect) |
| `health.summary` | View environment status | One status line per pod and open alarm counts, shown as a banner on the Help Desk home |
| `infrastructure.read` | View infrastructure health | `GET /api/reach/infrastructure` |
| `capacity.read` | View capacity | `GET /api/reach/capacity` |
| `insights.read` | View session insights | `GET /api/reach/clients`, `/logon`, `/uag`, `/global-sessions` (Infrastructure > Clients & protocols, Logon, UAG, Global Entitlements) |
| `alarms.read` | View alarms | `GET /api/reach/alarms`, `/status`, `/snapshot` |
| `health.checks.run` | Run health checks now | Run check now on Environment Health: an immediate read-only poll |
| `alarms.acknowledge` | Acknowledge alarms | `POST /api/reach/alarms/{id}/ack` |
| `dash.create` | Create dashboards | Create, edit and delete your own dashboards |
| `dash.share` | Share dashboards | Share a dashboard with roles and publish read-only templates |
| `reach.config.read` | View monitoring settings | `GET /api/reach/config`, `GET /api/reach/alarms/thresholds`, `GET /api/reach/notify` |
| `reach.settings.write` | Change alarm thresholds | `PUT/DELETE /api/reach/alarms/thresholds` |
| `monitoring.components.write` | Manage monitored components | Add, edit, turn on or off, test and remove monitored components |
| `relay.read` | View Relay status | Relay health, version, assignments and last-seen age |
| `users.manage` | Manage users | Users, password resets, unlocks, AD group mappings |
| `roles.manage` | Manage roles | Create/edit/delete custom roles |
| `users.export` | Export user activity | The Unique users report and its CSV export |
| `audit.read` | View audit log | `GET /api/app/admin/audit` |

Every check runs on the server:

- A middleware gate maps each non-Reach `/api` route to a permission by method and path (table above). `/api/health`,
  `GET /api/settings/client-config` and `/api/app/auth/*` are open without a Nova Hub sign-in. Relay agent routes
  (`/api/relay/agent/*`) and HA peer routes (`/api/ha/peer/*`) authenticate with their own keys; `GET /api/ha/role` is open for
  load balancer checks.
- `/api/reach/*`, `/api/app/*`, `/api/dash/*`, `/api/about` and Relay control routes check their own permission; the gate still refuses them with no sign-in.
- The UI hides buttons you can't use (session/machine actions, settings saves, threshold edits, admin tabs). This is
  only convenience; the server enforces every permission.
- Responses: `401 {appSignIn:true}` means not signed in or the session ended (the UI returns to the sign-in);
  `403 {mustChangePassword:true}` means a password change is needed; `403 {permission:"..."}` means the role lacks it.

Role, group-mapping, enable/disable and password changes apply at the next request. No sign-out needed. When an admin
changes a user's role or disables the user, that user's sessions end.

## Passwords, lockout and sessions

- PBKDF2-SHA256 with a per-user random salt. The default is 600,000 iterations, with a floor of 100,000. Hashes are re-hashed at
  the next sign-in when the iteration count is raised. Hashes never leave the server.
- Minimum length is `MinPasswordLength` (default 12) and the password can't contain the user name. New users can be forced to
  change at first sign-in.
- **Lockout**: after `MaxFailedAttempts` (5) wrong passwords in a row, the account is locked for `LockoutMinutes` (15).
  Unknown user names are locked the same way, so the screen doesn't reveal which names exist. The same rule applies to `DOMAIN\name`
  (no LDAP bind is tried while locked). A domain controller outage doesn't count as a failure. Admins unlock in Settings >
  Access control > Lockouts (or Users).
- Sessions: HttpOnly `hd_app` cookie, SameSite=Strict, Secure on HTTPS. The idle timeout is 8 h (`SessionIdleMinutes`) and the hard limit is 12 h
  (`SessionMaxHours`). Sessions live in memory, so a service restart signs everyone out.

## Domain sign-in (LDAPS)

Off by default. Add one or more domains in Settings > Access control > Domains & groups: NetBIOS name, DNS name and, if
needed, fixed domain controllers, port (636), base DN and timeout. Without fixed servers the Hub locates domain controllers
through the Windows locator or DNS. **Test connection** checks LDAPS and reads the rootDSE.

A `HelpDesk:Directory` section in `appsettings.Local.json` (`Enabled`, `Domain`, `DnsDomain`, `Servers`, `Port`, `BaseDn`,
`ValidateServerCertificate`, `TimeoutSeconds`, `LocateDomainControllers`) creates the default domain once; after that, edit it
in Settings. Keep `ValidateServerCertificate` on.

How it works:

1. The user types `DOMAIN\jdoe` or `jdoe@<DnsDomain>`. Domains that are not configured are refused.
2. The server opens LDAPS (TLS, port 636, certificate checked) to the first reachable domain controller and binds **as the
   user** with their password. Sign-in needs no service bind account.
3. With that bind it reads the user's group membership, nested groups included (`LDAP_MATCHING_RULE_IN_CHAIN`), under the base DN.
4. Groups mapped under Group mappings give the roles. A user in several mapped groups gets every one of
   those roles' permissions. If no mapped group matches, sign-in is refused (and audited). If no groups are mapped at all,
   domain sign-in is refused before any bind.
5. On every request the current mappings are re-checked against the groups found at sign-in. Removing a mapping takes effect
   right away, and a group membership change in AD takes effect at the user's next sign-in.

The password is used only for that one bind and is never stored. Windows Negotiate (Kerberos/NTLM single sign-on) is not
supported.

## Microsoft Entra ID OIDC

Microsoft Entra ID sign-in is optional and off by default. Local and AD sign-in remain available. Configure it in
Settings > Access control > Microsoft Entra ID; only the built-in local Administrator can save, test or change mappings.

### Register Nova Hub in Microsoft Entra

1. Open **Microsoft Entra admin center > Identity > Applications > App registrations** and select **New registration**.
2. Set **Name** to `Nova Hub`.
3. Select **Accounts in this organizational directory only**.
4. Leave **Redirect URI** empty for now and select **Register**.
5. On **Overview**, copy **Directory (tenant) ID** and **Application (client) ID** into
   **Nova Hub > Settings > Access control > Microsoft Entra ID**.
6. Copy the **Web redirect URI** generated by Nova Hub.
7. In the app registration, open **Authentication > Add a platform > Web**, paste that exact URI, and save.

The generated URI uses the HTTPS address currently open in the browser. Users must be able to resolve that name, reach it
from the corporate network, and trust its TLS certificate. Microsoft does not require inbound network access to Nova Hub.
Include a non-default HTTPS port when one appears in the generated URI. Do not register `localhost`, an IP address, or a
different alias unless that is the supported address users will open.

### Configure certificate authentication

1. Obtain a client-authentication certificate through the approved certificate process.
2. On the Nova Hub server, import the certificate with its private key into
   **Certificates (Local Computer) > Personal > Certificates** (`Cert:\LocalMachine\My`).
3. Keep the private key non-exportable and grant `NT SERVICE\NovaHub` **Read** access under
   **All Tasks > Manage Private Keys**.
4. Export the public certificate only (`.cer`).
5. In the Entra app registration, open **Certificates & secrets > Certificates**, upload the public certificate, and save.
6. Copy the certificate thumbprint into Nova Hub.

Do not create a client secret. Nova Hub authenticates with the certificate and never exports or stores the private key.
Track certificate ownership and expiration so the replacement certificate is uploaded and tested before the current one
expires.

### Create and assign app roles

1. In the app registration, open **App roles > Create app role**.
2. Create the required roles with **Allowed member types** set to **Users/Groups**. Use stable values such as
   `NovaHub.Viewer`, `NovaHub.HelpDesk`, and `NovaHub.Administrator`; enable each role.
3. Open **Enterprise applications > Nova Hub > Users and groups > Add user/group**.
4. Assign each approved user or group to one app role.
5. In Nova Hub, map each Entra **App role value** to the appropriate **Nova Hub role**.

The value mapped in Nova Hub must match the Entra app-role **Value**. No Microsoft Graph application permission or
delegated permission is required for Nova Hub sign-in.

### Enable and verify sign-in

1. In Nova Hub, select **Save changes**.
2. Select **Test connection** and confirm the connection result appears.
3. Add at least one role mapping.
4. Select **Enable Microsoft Entra ID sign-in**, then select **Save changes** again and confirm the status is **Active**.
5. Sign out and select **Sign in with Microsoft**.
6. Confirm the assigned Nova Hub role and verify the sign-in entry in **Access control > Audit log**.

Keep the built-in local Administrator available as the recovery account. If sign-in fails, verify the exact redirect URI,
certificate thumbprint and private-key permission, app-role assignment, role-value mapping, DNS resolution, and trusted HTTPS
certificate before changing the configuration.

Nova Hub uses authorization code flow with PKCE, state and nonce; RS256 ID tokens are accepted only from the
configured tenant and client. Discovery, token and signing-key endpoints are restricted to that tenant under
`login.microsoftonline.com`. Client authentication uses a certificate-signed `private_key_jwt`; the private key is
never exported or stored in Hub. An OIDC Hub session cannot outlive the validated ID token; app-role mapping changes
apply on the next request. Configuration and mapping changes, tests, denied writes and sign-ins are audited.

Security controls:

- **Spoofing:** Microsoft signature, issuer, audience, tenant, object ID, nonce and mapped app role are validated.
- **Tampering:** HTTPS, PKCE and one-time state.
- **Repudiation:** audit entries use the opaque Entra object ID.
- **Information disclosure:** responses are bounded; tokens and email addresses are not logged.
- **Denial of service:** timeouts, response and transaction limits, a signed browser transaction cookie and a single shared
  discovery refresh.
- **Elevation of privilege:** roles are mapped on the server, and only the local Administrator can change the configuration.

## Storage

Users, roles, group maps, Entra configuration and app-role maps, lockouts and the audit log go in the existing SQLite store
(`%ProgramData%\NovaHub\data\hub.db`, tables `app_*`).

## Audit log

Written for setup, sign-in, failed sign-in, denied sign-in, lockouts and unlocks, role create/edit/delete, user
create/edit/enable/disable/delete, password set/change, and group map add/remove. The log shows the actor, the target and what changed (never a password). The newest
`AuditMaxRows` (20,000) are kept. Times are shown in CT. View it in Settings > Access control > Audit log (`audit.read`).

**Regular** (default) hides high-churn noise: `signin.failed`, `signin.locked`, `collector.failover` / `revert`, `component.pod.found`, `critical-pools.low` / `recovered`. Check **Advanced** to include them. Search matches actor, action, target, and detail; **Action** is exact (or a prefix if it ends with `.`); **By** filters actor. Use **More** to page older rows.

## Settings reference (`HelpDesk:AppAuth`)

| Key | Default | |
|---|---|---|
| `CookieName` | `hd_app` | |
| `SessionIdleMinutes` / `SessionMaxHours` | 480 / 12 | |
| `MaxFailedAttempts` / `LockoutMinutes` | 5 / 15 | |
| `MinPasswordLength` | 12 | |
| `Pbkdf2Iterations` | 600000 | floor 100000 |
| `SetupFromLocalhostOnly` | true | first-run setup only from the server itself |
| `AuditMaxRows` | 20000 | |
