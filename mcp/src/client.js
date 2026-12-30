/**
 * Thin HTTP client for the Nova Hub API (backend/hhd).
 * Auth: the app session cookie `hd_app` (HttpOnly, see backend/hhd/security/signin.py).
 * Pass the cookie VALUE via HELPDESK_SESSION_COOKIE, or a full Cookie header
 * via HELPDESK_COOKIE_HEADER. Never commit secrets.
 */
const COOKIE = "hd_app";
const DEFAULT_BASE = "http://localhost:8080";

export function getBaseUrl() {
  const raw = (process.env.HELPDESK_API_BASE || DEFAULT_BASE).trim().replace(/\/+$/, "");
  return raw || DEFAULT_BASE;
}

/** In-memory session cookie for this MCP process (set by login tool or env). */
let runtimeSessionCookie = null;

export function setRuntimeSessionCookie(value) {
  runtimeSessionCookie = value && String(value).trim() ? String(value).trim() : null;
}

export function getSessionCookieValue() {
  if (runtimeSessionCookie) return runtimeSessionCookie;
  const fromEnv = (process.env.HELPDESK_SESSION_COOKIE || "").trim();
  return fromEnv || null;
}

function buildCookieHeader() {
  const full = (process.env.HELPDESK_COOKIE_HEADER || "").trim();
  if (full) return full;
  const sid = getSessionCookieValue();
  if (sid) return `${COOKIE}=${sid}`;
  return null;
}

export async function apiFetch(path, { method = "GET", body, query, requireAuth = true } = {}) {
  const base = getBaseUrl();
  const url = new URL(path.startsWith("http") ? path : `${base}${path.startsWith("/") ? path : `/${path}`}`);
  if (query && typeof query === "object") {
    for (const [k, v] of Object.entries(query)) {
      if (v === undefined || v === null || v === "") continue;
      url.searchParams.set(k, String(v));
    }
  }

  const headers = { Accept: "application/json" };
  const cookie = buildCookieHeader();
  if (cookie) headers.Cookie = cookie;
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  if (requireAuth && !cookie) {
    const err = new Error(
      "Not authenticated. Set HELPDESK_SESSION_COOKIE (hd_app value) or HELPDESK_COOKIE_HEADER, " +
        "or call helpdesk_auth_login first."
    );
    err.code = "NO_SESSION";
    throw err;
  }

  const res = await fetch(url, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    redirect: "manual",
  });

  const text = await res.text();
  let data;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { raw: text };
  }

  if (res.status === 401) {
    const err = new Error("API returned 401 Unauthorized — session cookie missing/expired. Re-login or refresh HELPDESK_SESSION_COOKIE.");
    err.code = "UNAUTHORIZED";
    err.status = 401;
    err.data = data;
    throw err;
  }

  if (!res.ok) {
    const msg =
      (data && (data.error || data.message || data.title)) ||
      `HTTP ${res.status} ${res.statusText}`;
    const err = new Error(String(msg));
    err.code = "HTTP_ERROR";
    err.status = res.status;
    err.data = data;
    throw err;
  }

  // Capture the app session cookie from login responses
  const setCookie = res.headers.getSetCookie?.() || [];
  for (const c of setCookie) {
    const m = new RegExp(`^${COOKIE}=([^;]+)`, "i").exec(c);
    if (m) setRuntimeSessionCookie(decodeURIComponent(m[1]));
  }

  return { status: res.status, data, headers: res.headers };
}

export function textResult(obj) {
  const payload = typeof obj === "string" ? obj : JSON.stringify(obj, null, 2);
  return { content: [{ type: "text", text: payload }] };
}

export function errorResult(err) {
  const body = {
    ok: false,
    error: err.message || String(err),
    code: err.code || "ERROR",
    status: err.status,
    data: err.data,
  };
  return {
    content: [{ type: "text", text: JSON.stringify(body, null, 2) }],
    isError: true,
  };
}
