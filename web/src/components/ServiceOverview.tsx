/** Services tab of the Connection Server and UAG pages: status tiles, then collapsible service groups, each with its components
 * and an overall status (the layout of the UAG admin Home page, in the Hub theme). Read-only. */
import type { ReactNode } from "react";
import type { ReachLevel } from "../api/reachTypes";
import "../styles/svo.css";
import { groupRows, overallWord, rowDetail, rowSecondary, statusWord, type ServiceHealthRow, type SvcWord } from "../utils/serviceRows.ts";

export type SvoTile = { label: string; value: string | number | null | undefined; level?: ReachLevel | null; title?: string };

const tone = (w: SvcWord) => (w === "Healthy" ? "ok" : w === "Warning" ? "warn" : w === "Down" ? "down" : w === "Disabled" ? "off" : "unknown");
const lvTone = (l?: ReachLevel | null) => (l === "ok" || l === "warn" || l === "down" ? l : "unknown");

export function SvoTiles({ tiles }: { tiles: SvoTile[] }) {
  const shown = tiles.filter((t) => t.value !== null && t.value !== undefined && t.value !== "");
  return (
    <div className="svo-tiles">
      {shown.map((t) => (
        <div key={t.label} className={`svo-tile svo-tile--${lvTone(t.level)}`} title={t.title}>
          <div className="svo-tile__l">{t.label}</div>
          <div className="svo-tile__v">{typeof t.value === "number" ? t.value.toLocaleString() : t.value}</div>
        </div>
      ))}
    </div>
  );
}

export type SvoGroup = { key: string; title: string; subtitle?: string; rows: ServiceHealthRow[] };

function Group({ g, sessionsLabel, withSessions, withSecondary }: { g: SvoGroup; sessionsLabel: string; withSessions: boolean; withSecondary: boolean }) {
  const w = overallWord(g.rows);
  return (
    <details className="svo-grp" open>
      <summary className="svo-grp__head">
        <span className="svo-grp__t"><i className={`svo-dot svo-dot--${tone(w)}`} /><b>{g.title}</b>{g.subtitle ? <span className="svo-grp__s">{g.subtitle}</span> : null}</span>
        <span className="svo-grp__o"><span className="svo-grp__ol">Overall status</span><span className={`svo-word svo-word--${tone(w)}`}>{w}</span><span className="svo-chev" aria-hidden="true" /></span>
      </summary>
      <div className="svo-rows">
        <div className="svo-rows__l">Components</div>
        {g.rows.map((r) => {
          const sw = statusWord(r);
          const det = rowDetail(r);
          const sec = withSecondary ? rowSecondary(r) : null;
          return (
            <div key={r.key} className="svo-row">
              <span className="svo-row__n" title={r.code ?? r.key}><i className={`svo-dot svo-dot--${tone(sw)}`} />{r.label}</span>
              <span className="svo-row__m">
                {sec ? <span className="muted">{sec}</span> : null}
                {det ? <span className="muted">{det}</span> : null}
                {withSessions && r.sessions != null && sw !== "Disabled" ? <span className="muted" title={sessionsLabel}>{r.sessions.toLocaleString()} {r.sessions === 1 ? "session" : "sessions"}</span> : null}
              </span>
              <span className={`svo-word svo-word--${tone(sw)}`}>{sw}</span>
            </div>
          );
        })}
      </div>
    </details>
  );
}

/** `groups` come ready-made (UAG: one "Horizon Edge Service"), or are built from the rows' own `group` (Connection Server). */
export function ServiceOverview({ tiles, heading, count, groups, sessionsLabel = "Sessions via service", extra }: {
  tiles: SvoTile[]; heading: string; count?: string; groups: SvoGroup[]; sessionsLabel?: string; extra?: ReactNode;
}) {
  const all = groups.flatMap((g) => g.rows);
  return (
    <section className="svo" aria-label={heading}>
      <SvoTiles tiles={tiles} />
      <div className="svo-sec"><h3 className="svo-sec__t">{heading}</h3>{count ? <span className="svo-sec__c">{count}</span> : null}</div>
      {groups.map((g) => <Group key={g.key} g={g} sessionsLabel={sessionsLabel} withSessions={all.some((r) => r.sessions != null)} withSecondary={all.some((r) => rowSecondary(r))} />)}
      {extra}
    </section>
  );
}

export const groupsFromRows = (rows: ServiceHealthRow[], fallback: string): SvoGroup[] =>
  groupRows(rows, fallback).map((g) => {
    const on = g.rows.filter((r) => r.status !== "Disabled");
    const up = on.filter((r) => r.level === "ok").length;
    const known = on.filter((r) => r.level === "ok" || r.level === "warn" || r.level === "down").length;
    return { key: g.title, title: g.title, subtitle: known ? `${up} of ${known} up` : undefined, rows: g.rows };
  });
