import { useEffect, useState } from "react";
import { confirmDialog } from "../components/ConfirmHost";
import { acceptCsCertificate, fetchCsCertificates, type CsCertificate, type CsCertificates, type CsCertServer } from "../api/client";

/** The certificates every polled Connection Server presents; Accept is only needed where Horizon calls one not valid (a VIP
 *  certificate has no SAN for the server's own name). Hub reads each one (trusted chain, in date) and lists it once with what it is issued for, issuer, expiry and the servers that
 *  present it. Accept (confirmed, audited, administrators only) marks that exact certificate valid on every server presenting it; a renewed
 *  certificate has a new thumbprint and shows up here again. Nothing is typed. */
const DOT: Record<CsCertServer["state"], string> = { ok: "ok", failed: "down", pending: "unknown" };
const short = (h: string) => h.split(".")[0];
const day = (ms: number | null | undefined) => (ms ? new Date(ms).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "–");
const thumb = (sha: string) => sha.toUpperCase().replace(/(.{4})/g, "$1 ").trim().slice(0, 19) + "…";

function Servers({ list }: { list: CsCertServer[] }) {
  if (!list.length) return <span className="vip-sub">–</span>;
  return (
    <ul className="vip-servers">
      {list.map((s) => (
        <li key={`${s.pod}|${s.name}`} title={s.error ?? undefined}>
          <i className={`col-dot col-dot--${DOT[s.state]}`} aria-hidden="true" />
          <span className="vip-servers__n">{short(s.name)}</span>
        </li>
      ))}
    </ul>
  );
}

export function CsCertificatesPanel({ canEdit, onSaved, onError }: { canEdit: boolean; onSaved: (m: string) => void; onError: (m: string) => void }) {
  const [v, setV] = useState<CsCertificates | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  useEffect(() => {
    const load = () => void fetchCsCertificates().then(setV).catch(() => undefined);
    load();
    const t = window.setInterval(load, 30000);
    return () => window.clearInterval(t);
  }, []);
  if (!v) return null;
  const change = async (c: CsCertificate, accept: boolean) => {
    const names = c.sans.join(", ") || "–";
    const servers = c.servers.map((s) => short(s.name)).join(", ") || "–";
    const rows: [string, string][] = [["Issued for", names], ["Issuer", c.issuer || "–"], ["Expires", day(c.notAfter)], ["SHA-256", c.sha256.toUpperCase()], ["Servers", servers]];
    const ok = await confirmDialog(accept ? { title: "Accept this certificate?", rows, ok: "Accept" } : { title: "Stop accepting this certificate?", rows, ok: "Remove", danger: true });
    if (!ok) return;
    setBusy(c.sha256);
    try {
      setV(await acceptCsCertificate(c.sha256, accept));
      onSaved(accept ? `Certificate for ${c.sans[0] ?? "Connection Servers"} accepted.` : `Certificate for ${c.sans[0] ?? "Connection Servers"} no longer accepted.`);
    } catch (e) {
      onError(e instanceof Error ? e.message : "Change failed");
    } finally {
      setBusy(null);
    }
  };
  return (
    <div className="col-panel vip-panel">
      <div className="col-panel__head">
        <h4 className="col-panel__title">Certificates</h4>
      </div>
      <div className="table-wrap">
        <table className="data-table vip-table">
          <thead>
            <tr><th>Issued for</th><th>Issuer</th><th>Expires</th><th>Connection Servers</th><th>Status</th></tr>
          </thead>
          <tbody>
            {!v.certificates.length && !v.unread.length ? (
              <tr><td className="small" colSpan={5}>{v.probe ? "Pending" : "Certificate check off"}</td></tr>
            ) : null}
            {v.certificates.map((c) => {
              const trusted = !c.accepted && c.servers.length > 0 && c.servers.every((s) => s.horizonValid);
              const days = c.notAfter ? Math.floor((c.notAfter - v.nowMs) / 86400000) : null;
              return (
                <tr key={c.sha256}>
                  <td className="small">
                    <span className="vip-sans">{c.sans.slice(0, 2).map((n) => <span key={n} className="vip-chip vip-chip--sm">{n}</span>)}{c.sans.length > 2 ? <span className="vip-sub" title={c.sans.slice(2).join(", ")}>+{c.sans.length - 2}</span> : null}</span>
                    <span className="vip-sub vip-thumb" title={`SHA-256 ${c.sha256.toUpperCase()}`}>{thumb(c.sha256)}</span>
                  </td>
                  <td className="small">{c.issuer || "–"}</td>
                  <td className="small vip-nowrap">{day(c.notAfter)}{days != null ? <span className={days < 30 ? "vip-days vip-days--warn" : "vip-sub vip-days"}>{days < 0 ? "Expired" : `${days} d`}</span> : null}</td>
                  <td className="small"><Servers list={c.servers} /></td>
                  <td className="small">
                    <span className="vip-status">
                    {c.accepted ? <span className="pill pill--ok" title={`${c.accepted.by ?? ""} ${day(c.accepted.atMs)}`.trim()}>Accepted</span> : trusted ? <span className="pill pill--ok">Valid (Horizon)</span> : <span className="pill pill--warn">Not accepted</span>}
                    {canEdit && !trusted ? (c.accepted
                        ? <button type="button" className="btn btn--ghost btn--sm" disabled={busy !== null} onClick={() => void change(c, false)}>Remove</button>
                        : c.servers.length ? <button type="button" className="btn btn--primary btn--sm" disabled={busy !== null} onClick={() => void change(c, true)}>{busy === c.sha256 ? "Accepting…" : "Accept"}</button> : null) : null}
                    </span>
                    {c.accepted ? <span className="vip-sub vip-by">{c.accepted.by} · {day(c.accepted.atMs)}</span> : null}
                  </td>
                </tr>
              );
            })}
            {v.unread.length ? (
              <tr>
                <td className="small muted">Not read</td>
                <td className="small muted" colSpan={2}>{[...new Set(v.unread.map((s) => s.error).filter(Boolean))].join("; ") || "Pending"}</td>
                <td className="small"><Servers list={v.unread} /></td>
                <td />
              </tr>
            ) : null}
          </tbody>
        </table>
      </div>
    </div>
  );
}
