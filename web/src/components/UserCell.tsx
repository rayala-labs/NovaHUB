/** A user in any session or machine list - the name (sam), with the display name / UPN as tooltip. A SID shows only when
 * no directory knows it: greyed, tooltip "Name not found in AD". */
export type UserLike = { userName?: string | null; userId?: string | null; userDisplayName?: string | null; userUpn?: string | null; userUnresolved?: boolean | null };

const isSid = (v?: string | null) => !!v && /^S-1-\d+(-\d+)+$/i.test(v.trim());

export function userTip(r: UserLike): string | undefined {
  if (r.userUnresolved || isSid(r.userName)) return "Name not found in AD";
  return [r.userDisplayName, r.userUpn].filter(Boolean).join(" · ") || undefined;
}

export function UserCell({ r, href, empty = "–" }: { r: UserLike; href?: string | null; empty?: string }) {
  const name = r.userName || r.userId;
  if (!name) return <>{empty}</>;
  const tip = userTip({ ...r, userName: name });
  if (r.userUnresolved || isSid(name)) return <span className="uc-sid" title={tip}>{name}</span>;
  return href ? <a className="rl-link" href={href} title={tip}>{name}</a> : <span title={tip}>{name}</span>;
}
