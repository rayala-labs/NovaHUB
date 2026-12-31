/** One way to open a session from any session table (pool, farm, CS, UAG, Sessions list, Help Desk): the Help Desk
 * session detail, the same as searching for it. Read-only. */
export const hdHref = (tab: string, sub?: string) => `#/helpdesk/${tab}${sub ? "/" + encodeURIComponent(sub) : ""}`;
export const userKey = (s?: string | null) => { const v = s ?? ""; const i = v.indexOf("\\"); return (i >= 0 ? v.slice(i + 1) : v.split("@")[0]).toLowerCase(); };
export const sessionHref = (r: { id?: string | null }) => (r.id ? hdHref("session", r.id) : null);
export const userHref = (u?: string | null) => (u ? hdHref("user", userKey(u)) : null);
/** Disconnected sessions have no protocol: show an en dash. */
export const protoText = (p?: string | null) => (p && p.trim() ? p : "–");
export function statePill(s?: string | null): { cls: string; text: string } {
  const u = (s ?? "").toUpperCase();
  if (u === "CONNECTED") return { cls: "es-pill is-ok", text: "Connected" };
  if (u === "DISCONNECTED") return { cls: "es-pill is-off", text: "Disconnected" };
  return { cls: "es-pill is-unknown", text: u ? u.replace(/_/g, " ").toLowerCase().replace(/^\w/, (c) => c.toUpperCase()) : "–" };
}
/** Double-click or Enter on a row opens it; a click inside a link, button or input does its own thing. */
export function isOwnControl(t: EventTarget | null): boolean {
  return !!(t as HTMLElement | null)?.closest?.("a,button,input,select,textarea");
}

/** Open a machine's VM in the vSphere Client. With a VM moref (vm-123) and the vCenter instance UUID, the VM summary;
 * otherwise the vSphere Client search for the machine name. null when the vCenter FQDN is unknown (the link is hidden). */
export function vsphereVmUrl(vc?: string | null, name?: string | null, moref?: string | null, uuid?: string | null): string | null {
  const h = (vc ?? "").trim().replace(/^https?:\/\//, "").replace(/[:/].*$/, "");
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(h)) return null;
  if (moref && /^vm-\d+$/i.test(moref) && uuid && /^[0-9a-f-]{32,36}$/i.test(uuid))
    return `https://${h}/ui/app/vm;nav=v/urn:vmomi:VirtualMachine:${moref}:${uuid}/summary`;
  return name ? `https://${h}/ui/app/search?query=${encodeURIComponent(name)}` : `https://${h}/ui/`;
}
/** A user header shows the display name as the title and DOMAIN\sam underneath. */
export function userTitle(login?: string | null, display?: string | null): { title: string; sub: string | null } {
  const l = (login ?? "").trim(), d = (display ?? "").trim();
  if (d && d.toLowerCase() !== l.toLowerCase()) return { title: d, sub: l || null };
  return { title: l || d || "–", sub: null };
}
