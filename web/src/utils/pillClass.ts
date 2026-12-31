/** Map Horizon status/state strings to BrandStatus pill modifiers. */
export function pillClass(raw: string | null | undefined): string {
  const s = (raw ?? "").trim().toLowerCase().replace(/[\s-]+/g, "_");
  if (!s || s === "-") return "pill";

  const ok = [
    "ok", "connected", "active", "available", "healthy", "enabled", "online",
    "ready", "agent_ok", "powered_on", "poweredon", "on", "up", "running",
    "connected_session", "available_for_connection"
  ];
  const warn = [
    "disconnected", "warn", "warning", "maint", "maintenance", "pending",
    "degraded", "busy", "disconnected_session", "provisioning", "customizing",
    "waiting", "agent_pending", "unassigned"
  ];
  const err = [
    "error", "err", "failed", "failure", "offline", "unavailable", "unhealthy",
    "critical", "agent_unreachable", "powered_off", "poweredoff", "off", "down",
    "missing", "unknown_error"
  ];

  if (ok.includes(s) || s.startsWith("connected") || s === "true") return "pill pill--ok";
  if (warn.includes(s) || s.includes("maint") || s.includes("disconnect")) return "pill pill--warn";
  if (err.includes(s) || s.includes("fail") || s.includes("error") || s.includes("unreach")) return "pill pill--error";

  // severity words
  if (s === "info" || s === "information") return "pill";
  if (s === "warning") return "pill pill--warn";
  if (s === "error" || s === "audit_failure") return "pill pill--error";

  return "pill";
}
