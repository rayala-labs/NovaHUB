#!/usr/bin/env node
/**
 * Nova Hub MCP server (read-only).
 * Wraps the Nova Hub HTTP API under HELPDESK_API_BASE (default http://localhost:8080).
 * Destructive session/machine/AD/FSLogix actions are intentionally omitted.
 */
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import {
  apiFetch,
  errorResult,
  getBaseUrl,
  getSessionCookieValue,
  textResult,
} from "./client.js";

const TOOLS = [
  {
    name: "helpdesk_health",
    description:
      "Nova Hub API health check (GET /api/health). No auth required. Confirms the API is up.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "helpdesk_auth_me",
    description:
      "Service-account status (GET /api/auth/me). Uses the hd_app cookie from env or a prior login.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "helpdesk_auth_login",
    description:
      "Sign in to the app (POST /api/app/auth/login) with a local app account. Stores the hd_app cookie in-process. Prefer env HELPDESK_USERNAME / HELPDESK_PASSWORD; tool args override env. Password is never logged.",
    inputSchema: {
      type: "object",
      properties: {
        username: { type: "string", description: "App user name (default: HELPDESK_USERNAME)" },
        password: { type: "string", description: "App password (default: HELPDESK_PASSWORD)" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "helpdesk_auth_status",
    description:
      "Local MCP auth wiring status: API base URL, whether a session cookie is configured (value never returned), and /api/auth/me result when possible.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "helpdesk_sessions_list",
    description:
      "List Horizon sessions (GET /api/sessions). Read-only. Optional includeCpa for CPA multi-pod fan-out.",
    inputSchema: {
      type: "object",
      properties: {
        includeCpa: { type: "boolean", description: "Include CPA pod sessions (default false)" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "helpdesk_machines_list",
    description: "List Horizon machines (GET /api/machines). Read-only.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "helpdesk_pools_list",
    description: "List Horizon desktop pools (GET /api/pools). Read-only.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "helpdesk_fslogix_openfiles_diagnose",
    description:
      "Read-only FSLogix VHD open-files diagnose (GET /api/users/profile/fslogix/openfiles). Never closes SMB handles.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "UNC path to the VHD/VHDX (required)" },
      },
      required: ["path"],
      additionalProperties: false,
    },
  },
  {
    name: "helpdesk_fslogix_profile",
    description:
      "Read-only FSLogix profile/container probe for a user (GET /api/users/profile/fslogix). Useful for lock/orphan context.",
    inputSchema: {
      type: "object",
      properties: {
        sam: { type: "string", description: "sAMAccountName" },
        sid: { type: "string", description: "User SID (optional)" },
        hasSession: { type: "boolean", description: "Hint whether user has an active session" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "helpdesk_fslogix_housekeeping_summary",
    description:
      "Read-only FSLogix share housekeeping summary (GET /api/shares/fslogix/housekeeping/summary). Orphan/lock context; no delete.",
    inputSchema: {
      type: "object",
      properties: {
        annotateAd: { type: "boolean", description: "Annotate folders with AD status when possible" },
        maxFolders: { type: "number", description: "Cap folders scanned" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "helpdesk_groups_catalog",
    description:
      "Groups GE catalog â€” AD groups only (GET /api/users/groups/catalog). Read-only.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "helpdesk_users_search",
    description: "Search AD/Horizon people or groups (GET /api/users/search).",
    inputSchema: {
      type: "object",
      properties: {
        q: { type: "string", description: "Search query" },
        max: { type: "number", description: "Max results (default 50)" },
      },
      required: ["q"],
      additionalProperties: false,
    },
  },
  {
    name: "helpdesk_user_entitlements",
    description: "Person/group entitlements RO including additive entitlement matrix (GET /api/users/{id}/entitlements).",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string" },
        loginName: { type: "string" },
        displayName: { type: "string" },
        domain: { type: "string" },
        isGroup: { type: "boolean" },
      },
      required: ["id"],
      additionalProperties: false,
    },
  },
  {
    name: "helpdesk_events_list",
    description: "Audit/events list (GET /api/events). Optional hours, userSid, module filters. Read-only.",
    inputSchema: {
      type: "object",
      properties: {
        hours: { type: "number", description: "Lookback hours (default 24)" },
        userSid: { type: "string", description: "Optional user SID filter" },
        module: { type: "string", description: "Optional server-side audit module Equals filter" },
      },
      additionalProperties: false,
    },
  },
{
    name: "helpdesk_ad_connectivity",
    description: "AD connectivity probe (GET /api/ad/connectivity). Read-only.",
    inputSchema: {
      type: "object",
      properties: {
        domain: { type: "string", description: "Optional domain FQDN/NetBIOS" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "helpdesk_session_detail",
    description: "Session detail RO (GET /api/sessions/{id}/detail).",
    inputSchema: { type: "object", properties: { sessionId: { type: "string" }, podId: { type: "string" }, userName: { type: "string" }, userId: { type: "string" }, machineName: { type: "string" }, protocol: { type: "string" }, clientName: { type: "string" }, clientAddress: { type: "string" }, clientOs: { type: "string" }, clientVersion: { type: "string" }, gatewayHost: { type: "string" }, gatewayAddress: { type: "string" }, desktopName: { type: "string" }, poolName: { type: "string" }, sessionState: { type: "string" } }, required: ["sessionId"], additionalProperties: false },
  },
  {
    name: "helpdesk_pool_detail",
    description: "Pool detail RO (GET /api/pools/{id}/detail) including GE siblings + entitlement principals.",
    inputSchema: { type: "object", properties: { poolId: { type: "string" } }, required: ["poolId"], additionalProperties: false },
  },
  {
    name: "helpdesk_machine_detail",
    description: "Machine detail RO (GET /api/machines/{id}/detail).",
    inputSchema: { type: "object", properties: { machineId: { type: "string" } }, required: ["machineId"], additionalProperties: false },
  },
  {
    name: "helpdesk_application_detail",
    description: "Application detail RO (GET /api/applications/{id}/detail) including AGE member pools + entitlement principals.",
    inputSchema: { type: "object", properties: { applicationId: { type: "string" } }, required: ["applicationId"], additionalProperties: false },
  },

  {
    name: "helpdesk_infrastructure",
    description: "Infrastructure monitor RO (GET /api/infrastructure) including desktop-pool live KPIs when available.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "helpdesk_cpa_status",
    description: "CPA federation + per-pod auth summary RO (GET /api/cpa/status). Clarifies which remote peers need OnPod Connect now.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "helpdesk_farms_list",
    description:
      "List Horizon RDS farms inventory (GET /api/farms) — thick Farms entity RO.",
    inputSchema: { type: "object", properties: {} }
  },
  {
    name: "helpdesk_farm_detail",
    description:
      "Farm detail RO (GET /api/farms/{id}) including RDS hosts and linked apps.",
    inputSchema: {
      type: "object",
      properties: { farmId: { type: "string", description: "Farm id" } },
      required: ["farmId"]
    }
  },
  {
    name: "helpdesk_user_ad",
    description:
      "AD identity attributes densify for a user SID (GET /api/users/{id}/ad).",
    inputSchema: {
      type: "object",
      properties: {
        sid: { type: "string" },
        domain: { type: "string" },
        dn: { type: "string" }
      },
      required: ["sid"]
    }
  },
  {
    name: "helpdesk_group_ad",
    description: "AD group attributes densify (GET /api/groups/{sid}/ad).",
    inputSchema: {
      type: "object",
      properties: {
        sid: { type: "string" },
        domain: { type: "string" }
      },
      required: ["sid"]
    }
  },
  {
    name: "helpdesk_group_members",
    description: "AD nested user members of a group SID RO (GET /api/groups/{sid}/members). Thick Groups tab parity.",
    inputSchema: {
      type: "object",
      properties: {
        sid: { type: "string" },
        domain: { type: "string" },
        max: { type: "number" },
      },
      required: ["sid"],
      additionalProperties: false,
    },
  },
  {
    name: "helpdesk_alarms_list",
    description: "Horizon alarms from the Nova Hub alarm store RO (GET /api/reach/alarms). Open alarms by default; state=cleared|all with hours window. Includes poller status and thresholds. Times in CT.",
    inputSchema: {
      type: "object",
      properties: {
        state: { type: "string", enum: ["open", "cleared", "all"], description: "Default open" },
        pod: { type: "string", description: "Pod id filter" },
        hours: { type: "number", description: "Cleared window in hours (default 168)" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "helpdesk_alarms_thresholds",
    description: "Alarm / health thresholds in effect, with defaults and who last changed them RO (GET /api/reach/alarms/thresholds).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
];

async function callTool(name, args = {}) {
  switch (name) {
    case "helpdesk_health": {
      const { data } = await apiFetch("/api/health", { requireAuth: false });
      return textResult({ ok: true, base: getBaseUrl(), health: data });
    }
    case "helpdesk_auth_me": {
      const { data } = await apiFetch("/api/auth/me", { requireAuth: false });
      return textResult({ ok: true, me: data, cookieConfigured: Boolean(getSessionCookieValue() || process.env.HELPDESK_COOKIE_HEADER) });
    }
    case "helpdesk_auth_status": {
      const cookieConfigured = Boolean(getSessionCookieValue() || (process.env.HELPDESK_COOKIE_HEADER || "").trim());
      let me = null;
      let meError = null;
      try {
        const r = await apiFetch("/api/auth/me", { requireAuth: false });
        me = r.data;
      } catch (e) {
        meError = e.message;
      }
      return textResult({
        ok: true,
        base: getBaseUrl(),
        cookieConfigured,
        cookieSource: getSessionCookieValue()
          ? runtimeCookieSource()
          : (process.env.HELPDESK_COOKIE_HEADER ? "HELPDESK_COOKIE_HEADER" : "none"),
        // never echo cookie value
        me,
        meError,
        note: "Auth uses the HttpOnly app cookie hd_app. Set HELPDESK_SESSION_COOKIE to the cookie VALUE only.",
      });
    }
    case "helpdesk_auth_login": {
      const username = (args.username || process.env.HELPDESK_USERNAME || "").trim();
      const password = args.password || process.env.HELPDESK_PASSWORD || "";
      if (!username || !password) {
        return errorResult(
          Object.assign(new Error("username and password required (args or HELPDESK_USERNAME / HELPDESK_PASSWORD env)"), {
            code: "MISSING_CREDENTIALS",
          })
        );
      }
      const { data } = await apiFetch("/api/app/auth/login", {
        method: "POST",
        requireAuth: false,
        body: { username, password },
      });
      return textResult({
        ok: true,
        login: data,
        cookieConfigured: Boolean(getSessionCookieValue()),
        note: "Password not stored. Session cookie held in-process only; set HELPDESK_SESSION_COOKIE for persistence across restarts.",
      });
    }
    case "helpdesk_sessions_list": {
      const { data } = await apiFetch("/api/sessions", {
        query: { includeCpa: args.includeCpa === true ? "true" : "false" },
      });
      return textResult({ ok: true, count: Array.isArray(data) ? data.length : undefined, sessions: data });
    }
    case "helpdesk_pool_detail": {
      const poolId = args.poolId;
      if (!poolId) return errorResult(Object.assign(new Error("poolId required"), { code: "BAD_ARGS" }));
      const poolRes = await apiFetch("/api/pools/" + encodeURIComponent(String(poolId)) + "/detail");
      return textResult({ ok: true, detail: poolRes.data });
    }
    case "helpdesk_machine_detail": {
      const machineId = args.machineId;
      if (!machineId) return errorResult(Object.assign(new Error("machineId required"), { code: "BAD_ARGS" }));
      const machRes = await apiFetch("/api/machines/" + encodeURIComponent(String(machineId)) + "/detail");
      return textResult({ ok: true, detail: machRes.data });
    }
    case "helpdesk_application_detail": {
      const applicationId = args.applicationId;
      if (!applicationId) return errorResult(Object.assign(new Error("applicationId required"), { code: "BAD_ARGS" }));
      const appRes = await apiFetch("/api/applications/" + encodeURIComponent(String(applicationId)) + "/detail");
      return textResult({ ok: true, detail: appRes.data });
    }
    case "helpdesk_infrastructure": {
      const infraRes = await apiFetch("/api/infrastructure");
      return textResult({ ok: true, items: infraRes.data });
    }
    case "helpdesk_cpa_status": {
      const cpaRes = await apiFetch("/api/cpa/status");
      return textResult({ ok: true, status: cpaRes.data });
    }
    case "helpdesk_farms_list": {
      const farmsRes = await apiFetch("/api/farms");
      return textResult({ ok: true, farms: farmsRes.data });
    }
    case "helpdesk_farm_detail": {
      const farmId = args.farmId;
      if (!farmId) return errorResult(Object.assign(new Error("farmId required"), { code: "BAD_ARGS" }));
      const farmRes = await apiFetch("/api/farms/" + encodeURIComponent(String(farmId)));
      return textResult({ ok: true, detail: farmRes.data });
    }
    case "helpdesk_user_ad": {
      const sid = args.sid;
      if (!sid) return errorResult(Object.assign(new Error("sid required"), { code: "BAD_ARGS" }));
      const q = new URLSearchParams();
      if (args.domain) q.set("domain", String(args.domain));
      if (args.dn) q.set("dn", String(args.dn));
      const qs = q.toString();
      const adRes = await apiFetch("/api/users/" + encodeURIComponent(String(sid)) + "/ad" + (qs ? "?" + qs : ""));
      return textResult({ ok: true, attributes: adRes.data });
    }
    case "helpdesk_group_ad": {
      const sid = args.sid;
      if (!sid) return errorResult(Object.assign(new Error("sid required"), { code: "BAD_ARGS" }));
      const q = new URLSearchParams();
      if (args.domain) q.set("domain", String(args.domain));
      const qs = q.toString();
      const adRes = await apiFetch("/api/groups/" + encodeURIComponent(String(sid)) + "/ad" + (qs ? "?" + qs : ""));
      return textResult({ ok: true, attributes: adRes.data });
    }
    case "helpdesk_group_members": {
      const sid = args.sid;
      if (!sid) return errorResult(Object.assign(new Error("sid required"), { code: "BAD_ARGS" }));
      const q = new URLSearchParams();
      if (args.domain) q.set("domain", String(args.domain));
      if (args.max != null) q.set("max", String(args.max));
      const qs = q.toString();
      const memRes = await apiFetch("/api/groups/" + encodeURIComponent(String(sid)) + "/members" + (qs ? "?" + qs : ""));
      return textResult({ ok: true, result: memRes.data });
    }
    case "helpdesk_session_detail": {
      const id = args.sessionId;
      if (!id) return errorResult(Object.assign(new Error("sessionId required"), { code: "BAD_ARGS" }));
      const { data } = await apiFetch(`/api/sessions/${encodeURIComponent(String(id))}/detail`, {
        query: {
          podId: args.podId,
          userName: args.userName,
          userId: args.userId,
          machineName: args.machineName,
          protocol: args.protocol,
          clientName: args.clientName,
          clientAddress: args.clientAddress,
          clientOs: args.clientOs,
          clientVersion: args.clientVersion,
          gatewayHost: args.gatewayHost,
          gatewayAddress: args.gatewayAddress,
          desktopName: args.desktopName,
          poolName: args.poolName,
          sessionState: args.sessionState,
        },
      });
      return textResult({ ok: true, detail: data });
    }
    case "helpdesk_machines_list": {
      const { data } = await apiFetch("/api/machines");
      return textResult({ ok: true, count: Array.isArray(data) ? data.length : undefined, machines: data });
    }
    case "helpdesk_pools_list": {
      const { data } = await apiFetch("/api/pools");
      return textResult({ ok: true, count: Array.isArray(data) ? data.length : undefined, pools: data });
    }
    case "helpdesk_fslogix_openfiles_diagnose": {
      const { data } = await apiFetch("/api/users/profile/fslogix/openfiles", {
        query: { path: args.path },
      });
      return textResult({ ok: true, diagnose: data });
    }
    case "helpdesk_fslogix_profile": {
      const { data } = await apiFetch("/api/users/profile/fslogix", {
        query: {
          sam: args.sam,
          sid: args.sid,
          hasSession: args.hasSession === undefined ? undefined : String(args.hasSession),
        },
      });
      return textResult({ ok: true, profile: data });
    }
    case "helpdesk_fslogix_housekeeping_summary": {
      const { data } = await apiFetch("/api/shares/fslogix/housekeeping/summary", {
        query: {
          annotateAd: args.annotateAd === undefined ? undefined : String(args.annotateAd),
          maxFolders: args.maxFolders,
        },
      });
      return textResult({ ok: true, summary: data });
    }
    case "helpdesk_groups_catalog": {
      const { data } = await apiFetch("/api/users/groups/catalog");
      return textResult({ ok: true, catalog: data });
    }
    case "helpdesk_users_search": {
      const { data } = await apiFetch("/api/users/search", {
        query: { q: args.q, max: args.max ?? 50 },
      });
      return textResult({ ok: true, count: Array.isArray(data) ? data.length : undefined, people: data });
    }
    case "helpdesk_user_entitlements": {
      const id = args.id;
      if (!id) return errorResult(Object.assign(new Error("id required"), { code: "BAD_ARGS" }));
      const q = new URLSearchParams();
      if (args.loginName) q.set("loginName", String(args.loginName));
      if (args.displayName) q.set("displayName", String(args.displayName));
      if (args.domain) q.set("domain", String(args.domain));
      if (args.isGroup) q.set("isGroup", "true");
      const qs = q.toString();
      const entRes = await apiFetch("/api/users/" + encodeURIComponent(String(id)) + "/entitlements" + (qs ? "?" + qs : ""));
      return textResult({ ok: true, result: entRes.data });
    }
    case "helpdesk_events_list": {
      const { data } = await apiFetch("/api/events", {
        query: { hours: args.hours ?? 24, userSid: args.userSid },
      });
      return textResult({ ok: true, count: Array.isArray(data) ? data.length : undefined, events: data });
    }
    case "helpdesk_ad_connectivity": {
      const { data } = await apiFetch("/api/ad/connectivity", {
        query: { domain: args.domain },
      });
      return textResult({ ok: true, connectivity: data });
    }
    case "helpdesk_alarms_list": {
      const { data } = await apiFetch("/api/reach/alarms", {
        query: { state: args.state, pod: args.pod, hours: args.hours },
      });
      return textResult({ ok: true, alarms: data });
    }
    case "helpdesk_alarms_thresholds": {
      const { data } = await apiFetch("/api/reach/alarms/thresholds");
      return textResult({ ok: true, thresholds: data });
    }
    default:
      return errorResult(Object.assign(new Error(`Unknown tool: ${name}`), { code: "UNKNOWN_TOOL" }));
  }
}

function runtimeCookieSource() {
  // client.js keeps runtime vs env; we only report a safe label
  if ((process.env.HELPDESK_SESSION_COOKIE || "").trim()) return "HELPDESK_SESSION_COOKIE|runtime";
  return "runtime";
}

const server = new Server(
  { name: "nova-hub", version: "1.0.0" },
  { capabilities: { tools: {} } }
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const name = request.params.name;
  const args = request.params.arguments || {};
  try {
    return await callTool(name, args);
  } catch (err) {
    return errorResult(err);
  }
});

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error("nova-hub-mcp failed:", err);
  process.exit(1);
});
