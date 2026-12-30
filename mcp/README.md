# Nova Hub MCP (read-only)

**Author:** Kaveen Rayala

Wraps the **Nova Hub** HTTP API (`backend/`) as [Model Context Protocol](https://modelcontextprotocol.io/) tools so MCP-capable clients can query sessions, machines, pools, FSLogix diagnose, GE groups, users, events, alarms, and AD connectivity — without opening the SPA.

**v1 is read-only.** Session disconnect/logoff/reset, machine reset/recover, AD unlock, FSLogix Close-SmbOpenFile / VHD delete, and HK stage/delete are **not** exposed.

## Requirements

- Node.js 20 or later
- A reachable Nova Hub API; use the HTTPS URL and port configured during installation

## Install / start

```powershell
cd mcp
npm ci
npm start
```

Smoke (health + MCP `tools/list`):

```powershell
npm run smoke
```

One-shot start command for MCP clients:

```text
node src/index.js
```

(working directory = this `mcp/` folder, after `npm install`)

## Auth

The app authenticates operators with an **HttpOnly cookie** named `hd_app` (see `backend/hhd/security/signin.py`).
Horizon is read server-side with the service account; the browser and MCP never see a Horizon token.

| Env var | Purpose |
|---------|---------|
| `HELPDESK_API_BASE` | API root (default `http://localhost:8080`) |
| `HELPDESK_SESSION_COOKIE` | Value of `hd_app` only (preferred) |
| `HELPDESK_COOKIE_HEADER` | Full `Cookie` header if you must pass multiple cookies |
| `HELPDESK_USERNAME` / `HELPDESK_PASSWORD` | Optional: local app account for `helpdesk_auth_login` (never commit) |

**Safe patterns**

1. Sign in to the app in a browser, copy the `hd_app` cookie **value** and set `HELPDESK_SESSION_COOKIE` in the MCP client env (not in git).
2. Or call `helpdesk_auth_login` with a local app account (or the env vars above). The cookie is held **in-process only** until the MCP server exits.
3. Never put passwords or cookie values in the repo. See `.env.example`.

`GET /api/health` works without a cookie.

## Tools (v1)

| Tool | API |
|------|-----|
| `helpdesk_health` | `GET /api/health` |
| `helpdesk_auth_me` | `GET /api/auth/me` |
| `helpdesk_auth_status` | local wiring + `/api/auth/me` |
| `helpdesk_auth_login` | `POST /api/app/auth/login` |
| `helpdesk_sessions_list` | `GET /api/sessions` |
| `helpdesk_pool_detail` | `GET /api/pools/{id}/detail` (GE siblings + entitlement principals RO) |
| `helpdesk_infrastructure` | `GET /api/infrastructure` (monitor + desktop-pool KPI strip RO) |
| `helpdesk_user_entitlements` | `GET /api/users/{id}/entitlements` (includes entitlement matrix RO) |
| `helpdesk_group_members` | `GET /api/groups/{sid}/members` (AD nested user members RO) |
| `helpdesk_machine_detail` | `GET /api/machines/{id}/detail` (agent/DNS/path/user RO) |
| `helpdesk_application_detail` | `GET /api/applications/{id}/detail` (publisher/protocol/ents RO) |
| `helpdesk_session_detail` | `GET /api/sessions/{id}/detail` (metrics, processes, FSLogix RO) |
| `helpdesk_machines_list` | `GET /api/machines` |
| `helpdesk_pools_list` | `GET /api/pools` |
| `helpdesk_fslogix_openfiles_diagnose` | `GET /api/users/profile/fslogix/openfiles` |
| `helpdesk_fslogix_profile` | `GET /api/users/profile/fslogix` |
| `helpdesk_fslogix_housekeeping_summary` | `GET /api/shares/fslogix/housekeeping/summary` |
| `helpdesk_groups_catalog` | `GET /api/users/groups/catalog` |
| `helpdesk_users_search` | `GET /api/users/search` |
| `helpdesk_events_list` | `GET /api/events` |
| `helpdesk_ad_connectivity` | `GET /api/ad/connectivity` |
| `helpdesk_alarms_list` | `GET /api/reach/alarms` |
| `helpdesk_alarms_thresholds` | `GET /api/reach/alarms/thresholds` |

## Connect an MCP client (project config)

Add to your MCP client's settings (project or user MCP config file). Adjust the absolute paths to your Node.js install and this folder:

```json
{
  "mcpServers": {
    "nova-hub": {
      "command": "<node-executable>",
      "args": ["src/index.js"],
      "cwd": "<nova-hub-repository>\\mcp",
      "env": {
        "HELPDESK_API_BASE": "https://<hub-host>:<port>",
        "HELPDESK_SESSION_COOKIE": "<paste hd_app value>"
      }
    }
  }
}
```

If `node` is already on `PATH`, you can use `"command": "node"` instead of the full exe path.

## Connect an MCP client (absolute paths)

Other MCP client configs use the same stdio shape. Example:

```json
{
  "nova-hub": {
    "command": "<node-executable>",
    "args": ["<nova-hub-repository>\\mcp\\src\\index.js"],
    "env": {
      "HELPDESK_API_BASE": "https://<hub-host>:<port>",
      "HELPDESK_SESSION_COOKIE": "<paste hd_app value>"
    }
  }
}
```

Prefer absolute `args[0]` to the entry script when the host does not set `cwd`. Restart the MCP connection after changing env cookies.

## Out of scope (v1)

- Close-SmbOpenFile / VHD delete / HK stage-delete
- Session disconnect / logoff / reset / message / process end
- Machine reset / recover / restart
- AD unlock / account writes
- Settings writes (shares, CPA overrides, ScreenConnect)

Gate any future write tools behind an explicit dangerous flag defaulting **OFF**.
