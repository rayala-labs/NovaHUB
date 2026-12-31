/** Help Desk lookup matching. One box matches (case-insensitive, partial) machine name, SAM / DOMAIN\sam / UPN,
 * and - through the directory people search (first, last, display name, email) - the user's sessions and machines. */
export type LookupPerson = { id?: string | null; loginName?: string | null; name?: string | null; displayName?: string | null; email?: string | null; domain?: string | null };
type S = { userName?: string | null; userId?: string | null; userDisplayName?: string | null; userUpn?: string | null; machineName?: string | null; clientName?: string | null; id?: string | null; desktopName?: string | null };
type M = { name?: string | null; dnsName?: string | null; userName?: string | null; assignedUserNames?: (string | null)[] | null };

export const lc = (s?: string | null) => (s ?? "").toLowerCase();
/** CORP\jdoe, jdoe@corp.example.com and jdoe all give "jdoe". */
export const userKey = (s?: string | null) => { const v = s ?? ""; const i = v.indexOf("\\"); return (i >= 0 ? v.slice(i + 1) : v.split("@")[0]).toLowerCase(); };
/** The query as typed, plus its SAM form when it was typed as DOMAIN\sam or a UPN. */
export function terms(q?: string | null): string[] {
  const t = lc(q).trim();
  if (!t) return [];
  const k = userKey(t);
  return k && k !== t ? [t, k] : [t];
}
/** Directory people whose name, display name, login or email contains the query: their SAM keys. */
export function personKeys(q: string | null | undefined, people: LookupPerson[] | null | undefined): Set<string> {
  const ts = terms(q), out = new Set<string>();
  for (const p of people ?? []) {
    const f = [p.loginName, p.name, p.displayName, p.email, p.domain && p.loginName ? `${p.domain}\\${p.loginName}` : null].map(lc);
    if (ts.some((t) => f.some((x) => x.includes(t)))) { const k = userKey(p.loginName ?? p.email ?? p.name); if (k) out.add(k); if (/^s-1-/i.test(p.id ?? "")) out.add(lc(p.id)); }
  }
  return out;
}
const hit = (ts: string[], ...v: (string | null | undefined)[]) => ts.some((t) => v.some((x) => lc(x).includes(t)));
export function matchSession(s: S, q: string | null | undefined, keys: Set<string>): boolean {
  const ts = terms(q);
  if (!ts.length) return true;
  return hit(ts, s.userName, s.userDisplayName, s.userUpn, s.userId, s.machineName, s.clientName, s.id, s.desktopName) || keys.has(userKey(s.userName)) || (!!s.userId && keys.has(lc(s.userId)));
}
export function matchMachine(m: M, q: string | null | undefined, keys: Set<string>): boolean {
  const ts = terms(q);
  if (!ts.length) return true;
  const users = [m.userName, ...(m.assignedUserNames ?? [])];
  return hit(ts, m.name, m.dnsName, ...users) || users.some((u) => u && keys.has(userKey(u)));
}
