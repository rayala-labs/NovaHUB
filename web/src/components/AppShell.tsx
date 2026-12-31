import { PageActionsMenu } from "./PageActionsMenu";
import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { poll, same } from "../utils/poll";
import type { AppUserInfo } from "../api/appAuth";
import { fetchAlarms, fetchApplications, fetchHealth, fetchInfraTree, fetchMachines, fetchNotifications, fetchUserPrefs, peek, saveUserPrefs } from "../api/client";
import { alarmChip, monitoringChip, type AreaChip } from "../utils/areaHealth";
import { envCountFresh, onEnvCounts, publishEnvCount } from "../utils/envCounts";
import type { AlarmRow, InfraTreeResponse } from "../api/reachTypes";
import { useCan } from "../appAuthContext";
import { ALL_ITEMS, DETAIL_KINDS, legacyHash, allowed, findItem, groupOf, hashFor, homeFor, navFor, parseDetail, parseHash, pickTab, subsFor, tabsFor, type Route } from "../nav";
import { onNavigate } from "../navBus";
import { alarmDots, buildNavTree, SIDEBAR_TABS } from "../navTree";
import { TabPanel, prefetchSections } from "../pages/TabPanel";
import { lazyPage } from "../utils/lazyPage";
import { Skeleton } from "./Skeleton";
import { PageBoundary } from "./PageBoundary";

const ComponentPage = lazyPage(() => import("../pages/ComponentPage"), (m) => m.ComponentPage);
const EntityDetail = lazyPage(() => import("../pages/EntityDetail"), (m) => m.EntityDetail);
const ClusterPage = lazyPage(() => import("../pages/ClusterPage"), (m) => m.ClusterPage);
import { applyPrefs, loadTheme, resolvedTheme, type ThemePref } from "../prefs";
import { ScopeContext, envOfPod, inScope, loadScope, podSiteOf, saveScope, scopeLabel, type Scope } from "../scope";
import type { AuthSession } from "../types";
import { ItemIcon, PageTabs, Sidebar, type Badge, type SidebarMode } from "./Sidebar";
import { TopBar } from "./TopBar";
import { WelcomeTour } from "./WelcomeTour";
import { REFRESHED_EVENT } from "./RefreshButton";
import { cleanZonePref, midnightMs, setZonePref, tzFmt, zoneLabel, type ZonePref } from "../utils/tz";
import { startTableColResize } from "../lib/tableColResize";

const LS_PREFS = "hd.web.navPrefs";
const LS_SIDEBAR_OLD = "hd.web.sidebarOpen";
/** Health dots and badges: a cheap poll (the server answers from its cache; unchanged data is a 304). */
const REFRESH_MS = 30_000;
const CT_TIME = tzFmt({ hour: "numeric", minute: "2-digit" });

type Props = { session: AuthSession; appUser: AppUserInfo; onSignOut: () => void };
type NavPrefs = { mode: SidebarMode; open: string[] | null };

function loadLocal(): NavPrefs {
  try {
    const raw = localStorage.getItem(LS_PREFS);
    if (raw) {
      const p = JSON.parse(raw) as Partial<NavPrefs>;
      return { mode: p.mode === "icons" ? "icons" : "expanded", open: Array.isArray(p.open) ? p.open.filter((k) => typeof k === "string") : null };
    }
    return { mode: localStorage.getItem(LS_SIDEBAR_OLD) === "0" ? "icons" : "expanded", open: null };
  } catch {
    return { mode: "expanded", open: null };
  }
}

const LS_START = "hd.web.startPage";
const LS_TZ = "hd.web.timeZone";
function lsGet(k: string): string | null {
  try {
    return localStorage.getItem(k);
  } catch {
    return null;
  }
}
function lsSet(k: string, v: string) {
  try {
    localStorage.setItem(k, v);
  } catch {
    /* ignore */
  }
}

/** Signed-in layout: navy top bar, grouped left menu, page with horizontal tabs only when it has several views. */
export function AppShell({ session, appUser, onSignOut }: Props) {
  const can = useCan();
  // Preferences › Start page (per user, server-side; cached here for the first paint) and Time zone.
  const [startPage, setStartPage] = useState<string>(() => lsGet(LS_START) ?? "dashboard");
  const [timeZone, setTimeZone] = useState<ZonePref>(() => {
    const z = cleanZonePref(lsGet(LS_TZ));
    setZonePref(z);
    return z;
  });
  const [versionLine, setVersionLine] = useState<string | null>(null);
  const [showWelcome, setShowWelcome] = useState(false);
  const startPages = useMemo(() => ALL_ITEMS.filter((i) => allowed(i, can)).map((i) => ({ id: i.id as string, label: i.label })), [can]);
  // Home (after sign-in and the logo link): the user's start page when they can open it, else Dashboard / Help desk home.
  const home = useMemo(() => {
    const it = findItem(startPage as never);
    return it && allowed(it, can) ? it.id : homeFor(can);
  }, [can, startPage]);
  const autoHome = useRef(!window.location.hash);
  const [hash, setHash] = useState(() => window.location.hash);
  // The header Refresh re-read this page's scope on the server; remount the page so it shows the fresh data.
  const [nonce, setNonce] = useState(0);
  useEffect(() => {
    const f = () => setNonce((n) => n + 1);
    window.addEventListener(REFRESHED_EVENT, f);
    return () => window.removeEventListener(REFRESHED_EVENT, f);
  }, []);
  const route: Route = useMemo(() => parseHash(hash, home), [hash, home]);
  const detail = useMemo(() => parseDetail(hash), [hash]);
  const [scope, setScope] = useState<Scope>(loadScope);
  const [theme, setTheme] = useState<ThemePref>(loadTheme);
  const [prefs, setPrefs] = useState<NavPrefs>(loadLocal);
  const prefsTouched = useRef(false);
  const [sideBadges, setSideBadges] = useState<Partial<Record<string, Badge>>>({});
  const [tabBadges, setTabBadges] = useState<Partial<Record<string, Badge>>>({});
  const [openAlarms, setOpenAlarms] = useState<AlarmRow[] | null>(null);
  const [todayAlarms, setTodayAlarms] = useState<AlarmRow[] | null>(null);
  const [counts, setCounts] = useState<{ down: number; warn: number } | null>(null);
  const [monitoringTiles, setMonitoringTiles] = useState<{ name: string; status: string | null }[] | null>(null);
  const [infra, setInfra] = useState<InfraTreeResponse | null>(() => peek(fetchInfraTree) ?? null);
  const [refreshedAt, setRefreshedAt] = useState<number | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    prefetchSections();
    void ComponentPage.preload().catch(() => undefined);
  }, []);

  // Drag column edges on every data-table / rl-table; widths stick in localStorage.
  useEffect(() => startTableColResize(document), []);

  // Theme applies only while the shell is up; the sign-in pages stay navy and light.
  useEffect(() => {
    applyPrefs(theme);
    if (theme !== "system") return;
    const mq = window.matchMedia?.("(prefers-color-scheme: dark)");
    const on = () => document.documentElement.setAttribute("data-theme", resolvedTheme("system"));
    mq?.addEventListener?.("change", on);
    return () => mq?.removeEventListener?.("change", on);
  }, [theme]);
  useEffect(
    () => () => {
      document.documentElement.removeAttribute("data-theme");
      document.documentElement.removeAttribute("data-density");
    },
    []
  );

  useEffect(() => {
    // Old #/directory/... bookmarks open Overview › Directory & Services or Environment › Entitled Groups.
    const fix = () => { const to = legacyHash(window.location.hash); if (to) window.history.replaceState(null, "", to); };
    fix();
    const onHash = () => { fix(); setHash(window.location.hash); };
    window.addEventListener("hashchange", onHash);
    if (!window.location.hash || (autoHome.current && window.location.hash !== hashFor({ page: home }))) {
      window.history.replaceState(null, "", hashFor({ page: home }));
      setHash(window.location.hash);
    }
    return () => window.removeEventListener("hashchange", onHash);
  }, [home]);

  // Cross-page links (Sessions filter, machine focus) still use navBus; mirror them into the address bar.
  useEffect(
    () =>
      onNavigate((req) => {
        const next = hashFor({ page: req.tab });
        if (window.location.hash !== next) window.location.hash = next;
        else setHash(next);
      }),
    []
  );

  // Leaving the first page stops the start-page redirect (prefs may arrive after the user has moved on).
  useEffect(() => {
    if (autoHome.current && hash && hash !== hashFor({ page: home })) autoHome.current = false;
  }, [hash, home]);
  const applyZone = useCallback((z: ZonePref, save: boolean) => {
    setTimeZone(z);
    setZonePref(z);
    lsSet(LS_TZ, z);
    setNonce((n) => n + 1);
    if (save) void saveUserPrefs({ timeZone: z }).catch(() => undefined);
  }, []);
  const changeStart = useCallback((id: string) => {
    setStartPage(id);
    lsSet(LS_START, id);
    void saveUserPrefs({ startPage: id }).catch(() => undefined);
  }, []);
  useEffect(() => {
    fetchHealth()
      .then((h) => setVersionLine(`Nova Hub ${h.version}${h.commit ? " · " + h.commit : ""}`))
      .catch(() => undefined);
  }, []);

  // Sidebar prefs: per user on the server, localStorage as the fallback (and for the first paint).
  useEffect(() => {
    let stop = false;
    fetchUserPrefs()
      .then((p) => {
        if (stop) return;
        if (p.startPage) {
          setStartPage(p.startPage);
          lsSet(LS_START, p.startPage);
        }
        if (p.timeZone) applyZone(cleanZonePref(p.timeZone), false);
        if (!p.welcomeDone) setShowWelcome(true);
        if (prefsTouched.current) return;
        if (p.sidebarMode || p.sidebarOpen) setPrefs({ mode: p.sidebarMode === "icons" ? "icons" : "expanded", open: p.sidebarOpen ?? null });
      })
      .catch(() => undefined);
    return () => {
      stop = true;
    };
  }, []);
  const finishWelcome = useCallback(() => {
    setShowWelcome(false);
    void saveUserPrefs({ welcomeDone: true }).catch(() => undefined);
  }, []);
  useEffect(() => {
    try {
      localStorage.setItem(LS_PREFS, JSON.stringify(prefs));
    } catch {
      /* ignore */
    }
    if (!prefsTouched.current) return;
    const t = window.setTimeout(() => void saveUserPrefs({ sidebarMode: prefs.mode, sidebarOpen: prefs.open }).catch(() => undefined), 600);
    return () => window.clearTimeout(t);
  }, [prefs]);

  const canAlarms = can("alarms.read");
  const canMonitoring = can("reach.config.read") || can("settings.write");
  useEffect(() => {
    // The Monitoring chip follows the last Monitoring status of each component tile (read-only view, nothing is sent)
    if (!canMonitoring) return;
    const go = () => { fetchNotifications().then((v) => setMonitoringTiles((v.tiles ?? []).map((t) => ({ name: t.name, status: t.status })))).catch(() => undefined); };
    go();
    return poll(go, 60_000);
  }, [canMonitoring]);
  const canTree = can("infrastructure.read") || can("capacity.read") || can("insights.read");
  const tick = useCallback(async () => {
    setRefreshing(true);
    const jobs: Promise<unknown>[] = [];
    if (canAlarms)
      jobs.push(
        // Open alarms plus those cleared in the last 24 h, so the menu can dot what was active today.
        fetchAlarms({ state: "all", hours: 24 })
          .then((all0) => {
            const r = { ...all0, alarms: all0.alarms.filter((a) => a.state === "open") };
            setTodayAlarms(activeToday(all0.alarms));
            const area = (kinds: string[]): Badge | undefined => {
              const hits = r.alarms.filter((a) => kinds.includes(a.objectKind));
              return hits.length ? { count: hits.length, level: hits.some((a) => a.level === "down") ? "down" : "warn" } : undefined;
            };
            const all: Badge | undefined = r.counts.open ? { count: r.counts.open, level: r.counts.down > 0 ? "down" : "warn" } : undefined;
            // One alarm list feeds every badge: sidebar pages, and the tabs of the page that fixes them.
            setSideBadges((prev) => same(prev, {
              alarms: all,
              "problem-machines": area(["machine"]),
              vcenters: area(["vcenter-probe", "vcenter"]),
              nutanix: area(["prism-central", "nutanix-cluster", "ahv-host", "nutanix-storage", "nutanix-alert"]),
              "esxi-hosts": area(["esxi-host"]),
              "connection-servers": area(["connection-server", "cs"]),
              uags: area(["uag"]),
              environment: area(["pod", "license", "poller", "pool", "farm"]),
              overview: area(["rds-host", "datastore"])
            }));
            setTabBadges((prev) => same(prev, {
              active: all,
              pods: area(["pod", "license", "poller"]),
              pools: area(["pool"]),
              farms: area(["farm"]),
              "rds-hosts": area(["rds-host"]),
              datastores: area(["datastore"])
            }));
            setOpenAlarms(r.alarms);
            setCounts((prev) => same(prev, { down: r.counts.down, warn: Math.max(0, r.counts.open - r.counts.down) }));
          })
          .catch(() => {
            setSideBadges({});
            setTabBadges({});
            setTodayAlarms(null);
            setCounts(null);
          })
      );
    // The tree reuses the poller's last snapshot on the server: no extra calls to Horizon.
    if (canTree) jobs.push(fetchInfraTree().then(setInfra).catch(() => undefined));
    await Promise.all(jobs);
    setRefreshedAt(Date.now());
    setRefreshing(false);
  }, [canAlarms, canTree]);
  useEffect(() => {
    void tick();
    return poll(() => void tick(), REFRESH_MS);
  }, [tick]);

  // Environment counts in the sidebar: pools / farms / pods from the tree, applications / machines from their (server-cached) lists.
  const [envCounts, setEnvCounts] = useState<Record<string, number>>({});
  useEffect(() => onEnvCounts((c) => setEnvCounts((p) => same(p, c))), []);
  useEffect(() => {
    if (!infra) return;
    const n = (id: string) => infra.envs.reduce((a, e) => a + (e.types.find((t) => t.id === id)?.items.length ?? 0), 0);
    ["pools", "farms", "pods"].forEach((k) => publishEnvCount(k, n(k)));
  }, [infra]);
  const canHd = can("helpdesk.read");
  useEffect(() => {
    if (!canHd) return;
    const load = () => {
      // A visible list publishes every 60 s. Let that read feed the badge instead of duplicating it from the shell.
      if (!envCountFresh("applications", REFRESH_MS * 3))
        fetchApplications().catch(() => undefined);
      if (!envCountFresh("machines", REFRESH_MS * 3))
        fetchMachines().catch(() => undefined);
    };
    const t = window.setTimeout(load, 2500);
    const stop = poll(load, REFRESH_MS * 5);
    return () => { window.clearTimeout(t); stop(); };
  }, [canHd]);

  // A page the user has no permission for (old bookmark, typed hash) opens their home instead.
  const detailOk = detail && can(DETAIL_KINDS[detail.kind].permission) ? detail : null;
  const requested = findItem(detailOk ? DETAIL_KINDS[detailOk.kind].parent : route.page);
  const item = requested && allowed(requested, can) ? requested : findItem(home);
  const activeGroup = item ? groupOf(item.id) : undefined;

  // Default: only the home page's group open. The group and entry of the page in view open on arrival; a collapse wins until the page changes.
  const [closedHere, setClosedHere] = useState<Set<string>>(() => new Set());
  useEffect(() => setClosedHere(new Set()), [item?.id]);
  const openSet = useMemo(() => {
    const s = new Set(prefs.open ?? ["g:" + (groupOf(home) ?? "monitor")]);
    const force = (k: string) => { if (!closedHere.has(k)) s.add(k); };
    if (activeGroup) force("g:" + activeGroup);
    // The entry in view is open (Reports > its reports, Infrastructure > its pages).
    if (item && SIDEBAR_TABS.has(item.id)) force(item.id);
    if (activeGroup === "infrastructure") force("infrastructure");
    return s;
  }, [prefs.open, home, activeGroup, item, closedHere]);
  const onToggle = useCallback(
    (key: string, open: boolean) => {
      prefsTouched.current = true;
      setClosedHere((c) => {
        const n = new Set(c);
        if (open) n.delete(key);
        else n.add(key);
        return n;
      });
      setPrefs((p) => {
        let keys = [...(p.open ?? ["g:" + (groupOf(home) ?? "monitor")])];
        if (!open) keys = keys.filter((k) => k !== key && !k.startsWith(key + "/"));
        else if (key.startsWith("g:")) keys.push(key);
        else {
          // Only one deep tree open at a time: keep the groups and this row's own ancestors.
          keys = keys.filter((k) => k.startsWith("g:") || !k.includes("/") || key.startsWith(k + "/"));
          keys.push(key);
        }
        return { ...p, open: [...new Set(keys)] };
      });
    },
    [home]
  );
  // Small screens (phones, ~400px) start in icons mode; the burger opens the full sidebar for this visit only.
  const [small, setSmall] = useState(() => window.matchMedia?.("(max-width: 600px)").matches ?? false);
  const [smallOpen, setSmallOpen] = useState(false);
  useEffect(() => {
    const mq = window.matchMedia?.("(max-width: 600px)");
    if (!mq) return;
    const on = () => setSmall(mq.matches);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);
  const mode: SidebarMode = small ? (smallOpen ? "expanded" : "icons") : prefs.mode;
  const toggleMode = () => {
    if (small) return setSmallOpen((o) => !o);
    prefsTouched.current = true;
    setPrefs((p) => ({ ...p, mode: p.mode === "icons" ? "expanded" : "icons" }));
  };

  const groups = useMemo(
    () => buildNavTree(navFor(can), can, { infra, alarms: openAlarms, badges: { ...sideBadges, alarms: scope.env === "all" && scope.pod === "all" ? sideBadges.alarms : scopedAlarmBadge(openAlarms, scope) }, envCounts, scope,
      dots: alarmDots(scopedAlarms(todayAlarms, scope)) }),
    [can, infra, openAlarms, todayAlarms, sideBadges, envCounts, scope]
  );
  const changeScope = useCallback((s: Scope) => {
    setScope(s);
    saveScope(s);
  }, []);

  const allTabs = item && !detailOk ? tabsFor(item, can).filter((t) => !t.hidden) : [];
  // Reports, Overview and Environment list their views in the sidebar, so there is no tab row on the page.
  const tabs = item && SIDEBAR_TABS.has(item.id) ? [] : allTabs;
  const tab = item ? pickTab(item, item.id === route.page ? route.tab : undefined, can) : undefined;
  const tabObj = item ? tabsFor(item, can).find((t) => t.id === tab) : undefined;
  const subs = subsFor(tabObj, can);
  const sub = subs.length ? (subs.some((s) => s.id === route.sub) ? route.sub : subs[0].id) : item?.id === route.page && tab === route.tab ? route.sub : undefined;
  const tabLabel = allTabs.length > 1 && tabObj?.label !== item?.label ? tabObj?.label : undefined;
  const pageIsScoped = ["dashboard", "environment", "overview", "vcenters", "esxi-hosts", "connection-servers", "uags", "clusters", "datastores"].includes(item?.id ?? "");
  // Infra / Env from the open alarms in the header ENV / POD scope, plus Monitoring.
  const areas = useMemo<AreaChip[] | null>(() => {
    if (!canAlarms) return null;
    const open = openAlarms == null ? null : scopedAlarms(openAlarms, scope);
    return [alarmChip("infra", open), alarmChip("env", open), ...(canMonitoring ? [monitoringChip(monitoringTiles)] : [])];
  }, [canAlarms, canMonitoring, openAlarms, monitoringTiles, scope]);
  const health = canAlarms
    ? counts
      ? { level: (counts.down ? "down" : counts.warn ? "warn" : "ok") as "down" | "warn" | "ok", ...counts }
      : { level: "unknown" as const, down: 0, warn: 0 }
    : null;

  return (
    <ScopeContext.Provider value={scope}>
      <div className={`app-shell hd-shell${mode === "icons" ? " hd-shell--narrow" : ""}${small && smallOpen ? " hd-shell--overlay" : ""}`}>
        <TopBar
          scope={scope}
          onScope={changeScope}
          theme={theme}
          onTheme={setTheme}
          startPage={home}
          startPages={startPages}
          onStartPage={changeStart}
          timeZone={timeZone}
          onTimeZone={(z) => applyZone(z, true)}
          versionLine={versionLine}
          search={can("helpdesk.read") || can("infrastructure.read") || can("capacity.read")}
          homeHref={hashFor({ page: home })}
          onToggleSidebar={toggleMode}
          sidebarOpen={mode !== "icons"}
          appName={appUser.displayName || appUser.username}
          appUser={appUser.username}
          appRoles={appUser.roles.join(", ") || "No role"}
          onSignOut={onSignOut}
          health={health}
          areas={areas}
          refreshedCt={refreshedAt ? `${CT_TIME.format(refreshedAt)} ${zoneLabel()}` : null}
          onRefresh={() => void tick()}
          refreshing={refreshing}
        />
        <Sidebar
          groups={groups}
          active={item?.id ?? home}
          hash={hash}
          mode={mode}
          open={openSet}
          onToggle={onToggle}
          onEnv={(env) => changeScope({ env, pod: "all" })}
          onCollapse={small ? undefined : toggleMode}
        />
        <main className="app-main hd-main">
          {can("settings.write") && session.configured === false && session.hint ? (
            <div className="hd-sa-hint" role="note">
              <b>No Horizon data yet.</b> <a href="#/settings/components/credentials">1. Add a read-only service account</a> <a href="#/settings/components/cs">2. Add Connection Servers</a>
            </div>
          ) : null}
          {detailOk ? (
            <PageBoundary key={`${detailOk.kind}/${detailOk.id}/${detailOk.tab ?? ""}/${nonce}`}>
              <Suspense fallback={<Skeleton variant="page" />}>
                {detailOk.kind === "app" || detailOk.kind === "machine"
                  ? <EntityDetail key={`${detailOk.kind}/${detailOk.id}/${nonce}`} kind={detailOk.kind} id={detailOk.id} />
                  : detailOk.kind === "cluster"
                    ? <ClusterPage key={`${detailOk.id}/${nonce}`} id={detailOk.id} tab={detailOk.tab} />
                    : <ComponentPage key={`${detailOk.kind}/${detailOk.id}/${nonce}`} kind={detailOk.kind} id={detailOk.id} tab={detailOk.tab} tree={infra} />}
              </Suspense>
            </PageBoundary>
          ) : (
            <>
              <div className="hd-page-head">
                <h1 className="hd-page-head__title" title={pageIsScoped ? `Scope: ${scopeLabel(scope)}` : undefined}>
                  <ItemIcon id={item && SIDEBAR_TABS.has(item.id) && tab ? tab : item?.id ?? "dashboard"} />
                  {item && SIDEBAR_TABS.has(item.id) && tabObj ? tabObj.title ?? tabObj.label : item?.label ?? ""}
                  {tabLabel && !(item && SIDEBAR_TABS.has(item.id)) ? <span className="hd-page-head__tab"> · {tabLabel}</span> : null}
                </h1>
                {/* The header ENV / POD filter narrows this page: say so on the page, with a one-click way back to everything. */}
                {pageIsScoped && (scope.env !== "all" || scope.pod !== "all") ? (
                  <span className="hd-scopechip" role="status">
                    Filtered: {[scope.env === "all" ? "All environments" : scope.env, scope.pod === "all" ? "All pods" : scopeLabel(scope)].join(" · ")}
                    <button type="button" className="hd-scopechip__all" onClick={() => changeScope({ env: "all", pod: "all" })}>All</button>
                  </span>
                ) : null}
                {/* List pages put their ACTIONS menu here (ListHead portal), on the title line. */}
                <div id="hd-head-slot" className="hd-page-head__slot"><PageActionsMenu /></div>
              </div>
              {item && tabs.length > 1 ? <PageTabs label={item.label} tabs={tabs} active={tab} badges={tabBadges} hrefFor={(t) => hashFor({ page: item.id, tab: t })} /> : null}
              {item && tab && subs.length > 1 ? (
                <PageTabs small label={`${tabObj?.label ?? ""} views`} tabs={subs} active={sub} hrefFor={(s) => hashFor({ page: item.id, tab, sub: s === subs[0].id ? undefined : s })} />
              ) : null}
              <div className="hd-page-body">
                <PageBoundary key={`${item?.id}/${tab ?? ""}/${sub ?? ""}/${nonce}`}>
                  <TabPanel page={item?.id ?? home} tab={tab} sub={sub} />
                </PageBoundary>
              </div>
            </>
          )}
        </main>
        {showWelcome ? <WelcomeTour onDone={finishWelcome} setup={can("settings.write") && session.configured === false} /> : null}
      </div>
    </ScopeContext.Provider>
  );
}

/** The Alarms menu count follows the header ENV / POD scope: open alarms of pods in scope (red when any is critical, else amber). */
export function scopedAlarmBadge(alarms: AlarmRow[] | null | undefined, scope: Scope): Badge | undefined {
  if (!alarms) return undefined;
  const hits = scopedAlarms(alarms, scope);
  return hits.length ? { count: hits.length, level: hits.some((a) => a.level === "down") ? "down" : "warn" } : undefined;
}

/** Alarms of pods in the header ENV / POD scope. */
export function scopedAlarms(alarms: AlarmRow[] | null | undefined, scope: Scope): AlarmRow[] {
  return (alarms ?? []).filter((a) => {
    if (scope.env === "all" && scope.pod === "all") return true;
    const site = podSiteOf(a.podName)?.id ?? podSiteOf(a.podId)?.id ?? null;
    return inScope(scope, site ?? (a.podName || null), envOfPod(a.podName));
  });
}

/** Active today = open now, or raised or cleared since midnight in the user's time-zone preference. */
export function activeToday(alarms: AlarmRow[], now: number = Date.now()): AlarmRow[] {
  const m = midnightMs(now);
  return alarms.filter((a) => a.state === "open" || (a.firstSeenMs ?? 0) >= m || (a.clearedMs ?? 0) >= m);
}
