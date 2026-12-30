# Help Desk actions

**Author:** Kaveen Rayala

Help Desk actions run with the signed-in admin's own Horizon login. AD unlock and FSLogix handle actions run with the same admin's own AD credentials. The read-only service account that the poller uses for health and Help Desk data is never used to change anything.

## What it does

| Where | Actions |
|---|---|
| Session (Help Desk › Session, each session on Help Desk › User) | Send message (templates), Disconnect, Log off, Force log off, Reset VM, Restart VM, Fix stuck session |
| Session / Machine › Processes | End (Horizon process rows only; WinRM never stops anything) |
| Machine (Help Desk › Machine) | Restart, Reset, Recover, Rebuild, Enter / Exit maintenance, Unassign user, Assign user (dedicated pool, no user assigned) |
| Problem Machines | Restart, Reset, Recover for the selected machines (grouped per pod) |
| Help Desk › User › Entitlements | Add entitlement (desktop pool, application, global desktop, global application from the last poll), Remove (direct grants only; a grant through an AD group is changed in AD) |
| Help Desk › User › Account health | Unlock AD account (shown when the account is locked) |
| Help Desk › User › Profile | Check profile (the user's FSLogix VHD / VHDX files, read as the admin), and for a locked file: who holds it (file server session client), Log off that Horizon session, Close handle |
| RDS host page (Summary) | Enable host / Disable host (drain) |
| Help Desk › Action log | Every action: time, action, result, verified state, user, machine, pod, who did it. CSV export. 30 days on User / Session / Machine › Actions |
| Help Desk › Action log › Message templates | Message templates (edit needs `settings.write`) |
| Help Desk › User › Can't connect check | AD account, entitlements, sessions, machines, logon failures (7 days) from data the page already loaded; no extra Connection Server reads |

**Fix stuck session** runs Disconnect, then Force log off, then Reset VM, and stops at the first step that ends the session. Each step is logged.

## Gates (all required)

1. The `helpdesk.actions` permission (an app role with it, through an AD group mapping).
2. Help Desk actions turned on for the server (default **off**). A local Hub account with the built-in Administrator role turns them on or off in **Settings › General › Integrations › Help Desk actions**. The switch is saved in hub.db, takes effect at once, wins over `HelpDesk:Actions:Enabled` in config, and is audited (`helpdesk.switch.on` / `helpdesk.switch.off`, refusals `helpdesk.switch.denied`). Turning it off locks every unlocked admin. API: `GET` / `PUT /api/app/admin/helpdesk-actions` `{enabled}`.
3. A domain account. Local Hub accounts have no Horizon login and can't unlock.
4. The admin's own rights at the target: the Horizon role on that pod, the AD right to unlock the user (`lockoutTime` write on the user's OU), and membership of the file server's `BUILTIN\Administrators` (NetApp SVM or Windows) to list and close open files. The target refuses what the admin can't do, and the error shows in the result and the log.

## Unlock

- The first action opens **Unlock Help Desk actions** and asks for the password of the account the admin signed in to the Hub with.
- The Hub signs in to Horizon (`/rest/login`) on one Connection Server per pod and keeps Horizon's access and refresh tokens.
- The password is also kept, DPAPI-protected (machine scope, service account), in memory for the unlock window. It is unprotected only for the moment of an AD unlock (passed to the collector on stdin, never on the command line) or an FSLogix call (Windows `LogonUser` network-only credentials on a worker thread that always reverts).
- Tokens and the protected password live **in memory**, keyed by the Hub session. They are never written to disk, the database, logs or the browser.
- The Hub locks again (Horizon `/rest/logout` on every pod, protected password dropped) after **15 minutes without an action**, on **Lock**, on Hub sign-out, when the Hub session ends, when the server switch is turned off, and on service restart.
- A wrong password stops at the first pod, so one try is never multiplied across pods into AD lockouts. After 5 failed unlocks in 15 minutes the user is blocked for 15 minutes.
- Access tokens are refreshed after 20 minutes of activity. If the refresh fails, the Hub asks to unlock again.

## AD unlock

`collectors\AdUnlock.ps1` binds to the user's domain with Negotiate (signed and sealed) as the admin, finds the user by `objectSid`, sets `lockoutTime` to 0 and re-reads `msDS-User-Account-Control-Computed` on the same domain controller (verified "Unlocked" / "Still locked"). It never resets a password or enables a disabled account.

## FSLogix profile

- **Check profile** reads the user's container folder below the configured roots (**Settings › Shares › FSLogix container roots**) as the admin. For a locked VHD(X) it lists the file server's open handles for that file (`NetFileEnum`, matched on profile folder and file name) and the SMB sessions of the handle's user (`NetSessionEnum`, client address resolved to a host name).
- **Log off** appears when that host is one of the user's Horizon sessions; it is the normal Log off action.
- **Close handle** (last resort) closes every open handle on that one file (`NetFileClose`) and re-checks the lock. The path must be a `.vhd` / `.vhdx` file below a configured container root; anything else is refused before any file server call.

## Logging

- One row per target in `helpdesk_actions` (hub.db): time, actor (`DOMAIN\user`), pod, action, target, user, machine, pool, result, error, ms, verified state, detail. Retention follows **Settings › Data retention › Help Desk actions**.
- One audit entry per request (`helpdesk.<verb>`, `helpdesk.unlock`, `helpdesk.unlock.failed`, `helpdesk.lock`, `helpdesk.template.*`).
- Horizon's own event log, the domain controller's security log (4767) and the file server record the admin, not the service account.
- Passwords and tokens are never logged.

## Verification

After an action the Hub reads the target once: the session or machine (about 4 s later, up to 10 targets: "Session ended", "Disconnected", "In maintenance", "Still connected"), the RDS host's `enabled` flag, the AD account's lockout state, or the VHD lock. This is one read per target, made only after a user action. The poller's 5-minute schedule doesn't change.

## API

| Method | Path | Body |
|---|---|---|
| GET / POST | `/api/helpdesk/login` | POST `{password}` unlocks |
| POST | `/api/helpdesk/lock` | — |
| POST | `/api/helpdesk/session/{disconnect\|logoff\|logoff-forced\|reset\|restart\|send-message}` | `{podId, podName, sessions:[{id,user,machine,pool}], message?, severity?}` |
| POST | `/api/helpdesk/machine/{reset\|restart\|recover\|rebuild\|enter-maintenance-mode\|exit-maintenance-mode}` | `{podId, podName, machines:[{id,name,pool,user}]}` |
| POST | `/api/helpdesk/machine-unassign` | `{podId, podName, machine:{id,name,pool}, users:[{id,name}]}` |
| POST | `/api/helpdesk/machine-assign` | `{podId, podName, machine:{id,name,pool}, users:[{id: SID, name}]}` |
| POST | `/api/helpdesk/entitlement/{add\|remove}` | `{podId, podName, kind: desktop\|application\|global-desktop\|global-application, resource:{id,name}, principals:[{id: SID, name}]}` |
| POST | `/api/helpdesk/rds/{enable\|disable}` | `{podId, podName, hosts:[{id,name,farm}]}` |
| POST | `/api/helpdesk/ad-unlock` | `{sid, user, domain}` |
| POST | `/api/helpdesk/fslogix/check` | `{sam, sid, hasSession}` |
| POST | `/api/helpdesk/fslogix/close` | `{path, user}` |
| POST | `/api/helpdesk/process-end` | `{podId, podName, sessionId, processId, createTime, name, user, machine}` |
| POST | `/api/helpdesk/fix-stuck` | `{podId, podName, session:{id,user,machine,pool}}` |
| GET | `/api/helpdesk/actions?hours&user&machine&actor&limit` | — |
| GET / POST / DELETE | `/api/helpdesk/templates[/{id}]` | `{id?, label, text, severity}` (POST / DELETE need `settings.write`) |

Every write needs the `X-Hub-Request: 1` header. A request names its pod; with more than one pod unlocked, the Hub never guesses a pod. At most 50 targets go in one request, and each admin is limited to 60 targets per 10 minutes. `/api/machines/action/*` runs through the same path.

Horizon endpoints used for assignment, entitlements and RDS hosts (Horizon 2203+ REST): `POST /rest/inventory/v1/machines/{id}/action/assign-users`, `POST` / `DELETE /rest/entitlements/v1/{desktop-pools|application-pools|global-desktop-entitlements|global-application-entitlements}`, `GET` + `PUT /rest/inventory/v1/rds-servers/{id}`. Confirm them on the production Connection Server version before turning actions on.

## Threat model (STRIDE)

| | Risk | Control |
|---|---|---|
| **Spoofing** | Someone acts as another admin | Hub session cookie (`HttpOnly`, `Secure`, `SameSite=Strict`). Horizon tokens and the protected password are bound to the Hub session id, and Horizon / AD / the file server check the password themselves. Local accounts are refused. |
| **Tampering** | Forged cross-site request, or a path that reaches another file | `SameSite=Strict` plus the required `X-Hub-Request: 1` header (a cross-site form can't set it). Bodies are validated: verbs and entitlement kinds come from allowlists, users / groups must be SIDs, there's a bulk cap, and the request must name its pod. Close handle accepts only a `.vhd` / `.vhdx` below a configured container root (no `..`, no NUL, UNC only) and matches handles on profile folder plus file name. |
| **Repudiation** | "I didn't log that user off" | One `helpdesk_actions` row per target plus an audit entry, both with the real actor. Horizon, the domain controller and the file server record the same admin. |
| **Information disclosure** | Password or token leak | The password is kept only DPAPI-protected in process memory for the unlock window (15 min idle) and dropped on lock, sign-out, switch off or restart. It goes to PowerShell on stdin, never argv, and is never logged, stored or sent to the browser. LDAP binds are signed and sealed. Errors are truncated to 200–300 characters. |
| **Denial of service** | AD lockouts, a Connection Server flood, or a profile closed under a live session | A wrong password stops at the first pod, with a 5-failure block. Each admin is limited to 60 targets per 10 minutes, at most 50 targets per request, and 10 verify reads. Close handle needs a confirm and Log off is offered first. |
| **Elevation of privilege** | A read-only Hub user acts, or the Hub acts beyond the admin | `helpdesk.actions` is required, actions are off by default and only a local Administrator can turn them on, and every target applies the admin's own rights, so the Hub never grants more than Horizon, AD or the file server do. The service account is never used for writes. |

**Before you turn actions on in production,** have your security team review this design: the Hub relays the operator's password to Horizon, keeps it protected in memory for the unlock window, and uses it against AD (LDAP write) and file servers (SMB admin API).
