import { useEffect, useRef, useState, type RefObject } from "react";
import { BRANDING } from "../branding";
import { envLabel as envName, envOptions, podsForEnv, usePodSites, type EnvScope, type Scope } from "../scope";
import { fetchEnvironments, fetchGlobalSearch } from "../api/client";
import type { GlobalSearchResult } from "../api/reachTypes";
import { detailHref, hashFor } from "../nav";
import type { ThemePref } from "../prefs";
import { ZONE_OPTIONS, type ZonePref } from "../utils/tz";
import type { AreaChip } from "../utils/areaHealth";

type Props = {
  scope: Scope;
  onScope: (s: Scope) => void;
  theme: ThemePref;
  onTheme: (t: ThemePref) => void;
  /** Preferences › Start page (main pages this user can open, by nav name) and Time zone. */
  startPage: string;
  startPages: { id: string; label: string }[];
  onStartPage: (id: string) => void;
  timeZone: ZonePref;
  onTimeZone: (z: ZonePref) => void;
  /** "Nova Hub <version> · <commit>" from /api/health. */
  versionLine?: string | null;
  search: boolean;
  homeHref: string;
  onToggleSidebar: () => void;
  sidebarOpen: boolean;
  /** The signed-in app user's display name (never the polling service account). */
  appName: string;
  appUser: string;
  appRoles: string;
  onSignOut: () => void;
  /** Compact overall health; omitted when the user can't read alarms. */
  health?: { level: "ok" | "warn" | "down" | "unknown"; down: number; warn: number } | null;
  /** Infra / Env / Monitoring chips next to the critical pill. */
  areas?: AreaChip[] | null;
  /** Last refresh, in the user's zone with its label ("2:45 PM CT"). */
  refreshedCt?: string | null;
  onRefresh?: () => void;
  refreshing?: boolean;
};

function initials(name: string): string {
  const parts = name.split(/[\s.\\@]+/).filter(Boolean);
  if (!parts.length) return "HD";
  return ((parts[0][0] ?? "") + (parts.length > 1 ? parts[parts.length - 1][0] ?? "" : parts[0][1] ?? "")).toUpperCase();
}

function kindLabel(kind: GlobalSearchResult["kind"]): string {
  return ({ session: "Session", machine: "VM", pod: "Pod", cs: "Connection Server", uag: "UAG", vcenter: "vCenter",
    esxi: "ESXi", pool: "Pool", farm: "Farm", datastore: "Datastore" } as Record<string, string>)[kind] ?? kind;
}

function searchHref(result: GlobalSearchResult): string {
  if (result.kind === "session") return hashFor({ page: "helpdesk", tab: "lookup", sub: result.label });
  if (result.kind === "machine") return hashFor({ page: "helpdesk", tab: "lookup", sub: result.id });
  return detailHref(result.kind, result.id);
}

/** Close a popover on outside click or Escape. */
function usePopover(): [boolean, (v: boolean) => void, RefObject<HTMLDivElement | null>] {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);
  return [open, setOpen, ref];
}

export function TopBar(p: Props) {
  const [q, setQ] = useState("");
  const [results, setResults] = useState<GlobalSearchResult[]>([]);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searching, setSearching] = useState(false);
  const searchRef = useRef<HTMLFormElement>(null);
  const [userOpen, setUserOpen, userRef] = usePopover();
  usePodSites(); // re-render when pods are discovered
  useEffect(() => {
    // The stored environments (Env filter) and each pod's stored Env; refreshed so an edit elsewhere shows up
    const go = () => { void fetchEnvironments().catch(() => undefined); };
    go();
    const t = window.setInterval(go, 60_000);
    return () => window.clearInterval(t);
  }, []);
  useEffect(() => {
    const text = q.trim();
    if (!p.search || text.length < 2) {
      setResults([]);
      setSearchOpen(false);
      setSearching(false);
      return;
    }
    const abort = new AbortController();
    const timer = window.setTimeout(() => {
      setSearching(true);
      void fetchGlobalSearch(text, p.scope, abort.signal)
        .then((r) => {
          setResults(r.results);
          setSearchOpen(true);
        })
        .catch((e) => {
          if (e?.name !== "AbortError") setResults([]);
        })
        .finally(() => setSearching(false));
    }, 140);
    return () => {
      window.clearTimeout(timer);
      abort.abort();
    };
  }, [p.scope, p.search, q]);
  useEffect(() => {
    if (!searchOpen) return;
    const close = (e: MouseEvent) => {
      if (searchRef.current && !searchRef.current.contains(e.target as Node)) setSearchOpen(false);
    };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [searchOpen]);
  const pods = podsForEnv(p.scope.env);
  const options = envOptions();
  if (p.scope.env !== "all" && !options.some((o) => o.id === p.scope.env)) options.push({ id: p.scope.env, label: p.scope.env, title: p.scope.env });

  const setEnv = (env: EnvScope) => {
    const pod = podsForEnv(env).some((x) => x.id === p.scope.pod) ? p.scope.pod : "all";
    p.onScope({ env, pod });
  };

  const h = p.health;
  const healthText = !h ? "" : h.level === "down" ? `${h.down} critical` : h.level === "warn" ? `${h.warn} warning` : h.level === "ok" ? "Healthy" : "No data";
  const envLabel = envName(p.scope.env);

  return (
    <header className="hd-topbar">
      <button
        type="button"
        className="hd-topbar__icon hd-topbar__burger"
        onClick={p.onToggleSidebar}
        aria-label={p.sidebarOpen ? "Collapse menu" : "Expand menu"}
        aria-expanded={p.sidebarOpen}
        title={p.sidebarOpen ? "Collapse menu" : "Expand menu"}
      >
        <svg viewBox="0 0 20 20" width="20" height="20" aria-hidden="true">
          <path d="M3 5h14M3 10h14M3 15h14" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
        </svg>
      </button>
      <a className="hd-brand" href={p.homeHref} aria-label={`${BRANDING.product}: home`} title="Home">
        <span className="hd-brand__mark" aria-hidden="true">
          <svg viewBox="0 0 32 32" width="28" height="28" focusable="false">
            <rect width="32" height="32" rx="8" fill="#24334d" />
            <path d="M16 4.5L18.6 13.4L27.5 16L18.6 18.6L16 27.5L13.4 18.6L4.5 16L13.4 13.4L16 4.5Z" fill="#e0b861" />
            <circle cx="16" cy="16" r="2.6" fill="#24334d" />
          </svg>
        </span>
        <span className="hd-brand__title">{BRANDING.product}</span>
      </a>

      <div className="hd-scope" role="group" aria-label="Scope">
        <label className="hd-pill" title="Environment">
          <span className="hd-pill__label">Env</span>
          <select value={p.scope.env} onChange={(e) => setEnv(e.target.value as EnvScope)} aria-label="Environment">
            {options.map((o) => (
              <option key={o.id} value={o.id} title={o.title}>
                {o.id === "all" ? "All" : o.label}
              </option>
            ))}
          </select>
        </label>
        <label className="hd-pill" title={`Pod (${envLabel})`}>
          <span className="hd-pill__label">Pod</span>
          <select value={p.scope.pod} onChange={(e) => p.onScope({ ...p.scope, pod: e.target.value })} aria-label="Pod">
            <option value="all">All</option>
            {pods.map((x) => (
              <option key={x.id} value={x.id}>
                {x.short}
              </option>
            ))}
          </select>
        </label>
      </div>

      {h ? (
        <a className={`hd-health hd-health--${h.level}`} href="#/alarms" title={`Open alarms: ${h.down} critical, ${h.warn} warning`}>
          <span className="hd-health__dot" aria-hidden="true" />
          <span className="hd-health__text">{healthText}</span>
        </a>
      ) : null}
      {p.areas?.length ? (
        <span className="hd-areas" role="group" aria-label="Area health">
          {p.areas.map((c) => (
            <a key={c.id} className={`hd-area hd-area--${c.level}`} href={c.href} title={c.title} aria-label={c.title.split("\n")[0]}>
              <span className="hd-area__dot" aria-hidden="true" />
              {c.label}
            </a>
          ))}
        </span>
      ) : null}
      {p.onRefresh ? (
        <span className="hd-refresh">
          <span className="hd-refresh__time" title="Last refresh">
            {p.refreshedCt ?? "–"}
          </span>
          <button type="button" className="hd-topbar__icon" onClick={p.onRefresh} disabled={p.refreshing} aria-label="Refresh now" title="Refresh now">
            <svg viewBox="0 0 20 20" width="16" height="16" aria-hidden="true" className={p.refreshing ? "hd-spin" : undefined}>
              <path d="M16 10a6 6 0 1 1-1.8-4.3M16 3.5v3.2h-3.2" stroke="currentColor" strokeWidth="1.8" fill="none" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </button>
        </span>
      ) : null}

      <span className="hd-topbar__spacer" />

      {p.search ? (
        <form
          ref={searchRef}
          className="hd-search"
          role="search"
          onSubmit={(e) => {
            e.preventDefault();
            if (results[0]) window.location.hash = searchHref(results[0]);
          }}
        >
          <svg viewBox="0 0 20 20" width="15" height="15" aria-hidden="true">
            <circle cx="8.5" cy="8.5" r="5.5" stroke="currentColor" strokeWidth="1.8" fill="none" />
            <path d="M13 13l4 4" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
          </svg>
          <input type="search" value={q} onChange={(e) => setQ(e.target.value)} onFocus={() => q.trim().length >= 2 && setSearchOpen(true)}
            onKeyDown={(e) => e.key === "Escape" && setSearchOpen(false)}
            placeholder="Search users, VMs, infrastructure" aria-label="Search users, sessions, machines and infrastructure" aria-expanded={searchOpen} />
          {searchOpen ? (
            <div className="hd-search__results" role="listbox" aria-label="Search results">
              {results.map((r) => (
                <a key={`${r.kind}:${r.id}`} href={searchHref(r)} className="hd-search__result" role="option" onClick={() => setSearchOpen(false)}>
                  <span className="hd-search__kind">{kindLabel(r.kind)}</span>
                  <span className="hd-search__copy"><strong>{r.label}</strong>{r.detail ? <small>{r.detail}</small> : null}</span>
                </a>
              ))}
              {!results.length ? <span className="hd-search__empty">{searching ? "Searching…" : "No local matches"}</span> : null}
            </div>
          ) : null}
        </form>
      ) : null}

      <div className="hd-pop" ref={userRef}>
        <button type="button" className="hd-user" aria-haspopup="menu" aria-expanded={userOpen} onClick={() => setUserOpen(!userOpen)}>
          <span className="sr-only">Account menu</span>
          <span className="hd-user__avatar" aria-hidden="true">
            {initials(p.appName || p.appUser)}
          </span>
          <span className="hd-user__text">
            <span className="hd-user__name">{p.appName || p.appUser}</span>
            <span className="hd-user__role">{p.appRoles}</span>
          </span>
          <svg viewBox="0 0 20 20" width="12" height="12" aria-hidden="true" className="hd-user__chev">
            <path d="M5 8l5 5 5-5" stroke="currentColor" strokeWidth="1.8" fill="none" strokeLinecap="round" />
          </svg>
        </button>
        {userOpen ? (
          <div className="hd-pop__menu hd-pop__menu--right" role="menu" aria-label="Account">
            <div className="hd-pop__line hd-pop__who">{p.appName || p.appUser}</div>
            <div className="hd-pop__line hd-pop__muted">{p.appRoles}</div>
            <div className="hd-pop__head">Theme</div>
            <div className="hd-pop__seg" role="group" aria-label="Theme">
              {(["light", "dark", "system"] as ThemePref[]).map((t) => (
                <button key={t} type="button" role="menuitemradio" aria-checked={p.theme === t} className="hd-pop__segbtn" onClick={() => p.onTheme(t)}>
                  {t === "light" ? "Light" : t === "dark" ? "Dark" : "Auto"}
                </button>
              ))}
            </div>
            <div className="hd-pop__head">Preferences</div>
            <label className="hd-pop__field">
              <span>Start page</span>
              <select value={p.startPage} onChange={(e) => p.onStartPage(e.target.value)}>
                {p.startPages.map((o) => (
                  <option key={o.id} value={o.id}>{o.label}</option>
                ))}
              </select>
            </label>
            <label className="hd-pop__field">
              <span>Time zone</span>
              <select value={p.timeZone} onChange={(e) => p.onTimeZone(e.target.value as ZonePref)}>
                {ZONE_OPTIONS.map((o) => (
                  <option key={o.id} value={o.id}>{o.label}</option>
                ))}
              </select>
            </label>
            {p.versionLine ? <div className="hd-pop__version">{p.versionLine}</div> : null}
            <a role="menuitem" className="hd-pop__item" href="#/about" onClick={() => setUserOpen(false)}>
              About
            </a>
            <button type="button" role="menuitem" className="hd-pop__item hd-pop__item--sep" onClick={p.onSignOut}>
              Sign out
            </button>
          </div>
        ) : null}
      </div>
    </header>
  );
}
