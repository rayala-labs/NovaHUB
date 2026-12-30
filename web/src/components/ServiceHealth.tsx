/** One service-health table shared by every infrastructure detail page's Services tab (Connection Server, UAG, vCenter, ESXi).
 * Friendly names (raw code in the tooltip), an Up / Down / Disabled / Unknown pill, detail only when not Up, grouped section rows,
 * an "N of N up" header and an optional Total row. */
import type { ReactNode } from "react";
import type { ReachLevel } from "../api/reachTypes";
import { StatusIcon } from "./ListTable";

import { rowDetail, rowSecondary, upCount, type ServiceHealthRow } from "../utils/serviceRows.ts";
export { rowDetail, rowSecondary, upCount, type ServiceHealthRow };

const icon = (l: ReachLevel | null | undefined) => (l === "ok" || l === "warn" || l === "down" ? l : "unknown");

export function ServiceHealthCard({ title, titleTip, rows, secondaryLabel, sessions = false, sessionsLabel = "Sessions", sessionsTip, total, extra }: {
  title: string; titleTip?: string; rows: ServiceHealthRow[]; secondaryLabel?: string; sessions?: boolean; sessionsLabel?: string; sessionsTip?: string;
  total?: { label: string; value: number | null | undefined; tip?: string } | null; extra?: ReactNode;
}) {
  const { up, known } = upCount(rows);
  const unk = rows.filter((r) => r.status !== "Disabled" && (r.level === "unknown" || r.level == null)).length;
  const withSec = !!secondaryLabel && rows.some((r) => rowSecondary(r));
  const cols = 2 + (withSec ? 1 : 0) + (sessions ? 1 : 0);
  return (
    <section className="ch-card" aria-label={title}>
      <header className="ch-card__head">
        <h3 className="ch-card__title" title={titleTip}>{title}</h3>
        <span className={`es-pill ${known && up === known ? "is-ok" : known ? "is-warn" : "is-unknown"}`}>{known ? `${up} of ${known} up${unk ? ` · ${unk} unknown` : ""}` : "Unknown"}</span>
      </header>
      {extra}
      <table className="es-t es-t--tight">
        <thead>
          <tr>
            <th>Service</th><th>Status</th>{withSec ? <th>{secondaryLabel}</th> : null}
            {sessions ? <th className="num" title={sessionsTip}>{sessionsLabel}</th> : null}
          </tr>
        </thead>
        <tbody>
          {rows.map((s, i) => {
            const l = icon(s.level);
            const pill = s.status === "Disabled" ? "is-off" : l === "ok" ? "is-ok" : l === "down" ? "is-down" : l === "warn" ? "is-warn" : "is-unknown";
            const head = s.group && (i === 0 || rows[i - 1].group !== s.group);
            const det = rowDetail(s);
            return [
              head ? <tr key={"g:" + s.key} className="es-t__sec"><th colSpan={cols} scope="colgroup">{s.group}</th></tr> : null,
              <tr key={s.key}>
                <td className="es-t__name" title={s.code ?? s.key}>{s.label}</td>
                <td>
                  <span className={`es-pill ${pill}`}><StatusIcon level={s.status === "Disabled" ? "unknown" : l} /> {s.status}</span>
                  {det ? <div className="muted small">{det}</div> : null}
                </td>
                {withSec ? <td className="muted">{rowSecondary(s) ?? "–"}</td> : null}
                {sessions ? <td className="num">{s.sessions == null ? "–" : s.sessions.toLocaleString()}</td> : null}
              </tr>
            ];
          })}
          {total ? (
            <tr className="es-t__total">
              <th scope="row" colSpan={cols - 1} title={total.tip}>{total.label}</th>
              <td className="num">{total.value == null ? "–" : total.value.toLocaleString()}</td>
            </tr>
          ) : null}
        </tbody>
      </table>
    </section>
  );
}
