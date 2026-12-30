/* ScreenConnect from Help Desk. Hub builds host-page links; ScreenConnect does the sign-in (SAML) and the session.
   Join / Backstage / tabs need the client ID (from the session's processes); without it the link opens the machine-name search. */
import { useEffect, useRef, useState } from "react";
import { fetchClientConfig, launchScreenConnect, launchScreenConnectMachine, type ScreenConnectLaunch } from "../api/client";
import { useCan } from "../appAuthContext";
import { safeExternalUrl } from "../utils/externalUrl";

let cfg: Promise<boolean> | null = null;
const scOn = () => (cfg ??= fetchClientConfig().then((c) => !!c.screenConnect, () => false));

const ITEMS: [keyof NonNullable<ScreenConnectLaunch["links"]>, string][] = [
  ["join", "Join"], ["backstage", "Backstage (join with options)"], ["general", "General"], ["timeline", "Timeline"],
  ["messages", "Messages"], ["commands", "Commands"], ["notes", "Notes"], ["search", "Find machine"]
];

export function ScreenConnectMenu({ sessionId, podId, machine, user }: { sessionId?: string | null; podId?: string | null; machine?: string | null; user?: string | null }) {
  const can = useCan();
  const [on, setOn] = useState(false);
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<ScreenConnectLaunch | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pos, setPos] = useState<{ top: number; left: number } | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const request = useRef(0);
  useEffect(() => { void scOn().then(setOn); }, []);
  useEffect(() => { request.current += 1; setRes(null); setError(null); setBusy(false); }, [sessionId, machine]);
  useEffect(() => {
    if (!open) return;
    const off = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("mousedown", off);
    document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("mousedown", off); document.removeEventListener("keydown", esc); };
  }, [open]);
  if (!on || !can("helpdesk.actions") || (!sessionId && !machine)) return null;
  const toggle = async (el: HTMLElement) => {
    if (open) { setOpen(false); return; }
    const r = el.getBoundingClientRect();
    setPos({ top: Math.round(r.bottom + 2), left: Math.round(Math.max(8, Math.min(r.left, window.innerWidth - 248))) });
    setOpen(true);
    if (res) return;
    setBusy(true); setError(null);
    const seq = ++request.current;
    try {
      const result = sessionId ? await launchScreenConnect(sessionId, machine ?? undefined, podId, user) : await launchScreenConnectMachine(machine ?? "", podId, user);
      if (request.current === seq) setRes(result);
    } catch (x) {
      if (request.current === seq) setError(x instanceof Error ? x.message : String(x));
    } finally {
      if (request.current === seq) setBusy(false);
    }
  };
  const links = Object.fromEntries(Object.entries(res?.links ?? {}).flatMap(([key, value]) => {
    const url = safeExternalUrl(value);
    return url ? [[key, url]] : [];
  })) as NonNullable<ScreenConnectLaunch["links"]>;
  return (
    <div className="rl-actions sc-menu" ref={ref}>
      <button type="button" className="btn btn--sm" aria-haspopup="menu" aria-expanded={open} onClick={(e) => void toggle(e.currentTarget)}>ScreenConnect ▾</button>
      {open ? (
        <div className="rl-menu rl-menu--fixed" role="menu" style={pos ? { position: "fixed", top: pos.top, left: pos.left, minWidth: 240 } : undefined}>
          {busy ? <span className="rl-menu__group" role="presentation">Finding client…</span> : null}
          {error ? <span className="rl-menu__group sc-menu__err" role="alert">{error}</span> : null}
          {res?.mode === "search" ? <span className="rl-menu__group" role="presentation">No client ID · machine search</span> : null}
          {ITEMS.filter(([k]) => links[k]).map(([k, label]) => (
            <span key={k} className="rl-menu__link">
              <a role="menuitem" href={links[k]} target="_blank" rel="noopener noreferrer" onClick={() => setOpen(false)}>{label} ↗</a>
            </span>
          ))}
        </div>
      ) : null}
    </div>
  );
}
