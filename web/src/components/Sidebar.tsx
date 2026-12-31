import { useState, type ReactNode } from "react";
import type { NavTab } from "../nav";
import type { SidebarGroup, TreeNode } from "../navTree";
import type { TabId } from "../types";

export type Badge = { count: number; level: "down" | "warn" | "info" };
export type SidebarMode = "collapsed" | "expanded" | "icons";

type Props = {
  onCollapse?: () => void;
  groups: SidebarGroup[];
  active: TabId;
  /** The address bar, so the row for the current page/object stays lit. */
  hash: string;
  mode: SidebarMode;
  open: Set<string>;
  onToggle: (key: string, open: boolean) => void;
  onEnv: (env: NonNullable<TreeNode["env"]>) => void;
};

// Simple 20x20 line icons (stroke only, no icon font).
const ICON: Record<string, string> = {
  dashboard: "M3 3h6v8H3zM11 3h6v5h-6zM11 10h6v7h-6zM3 13h6v4H3z",
  "my-dashboards": "M3 4h14v3H3zM3 9h6v7H3zM11 9h6v7h-6zM5 5.5h.01",
  alarms: "M10 3a5 5 0 0 1 5 5v4l1.5 2.5h-13L5 12V8a5 5 0 0 1 5-5zM8 17h4",
  "problem-machines": "M3 4h14v9H3zM7 17h6M10 13v4M10 6.5v3M10 11.2v.1",
  reports: "M4 16V9M8 16V5M12 16v-6M16 16V7M3 16.5h14",
  overview: "M3 3h6v6H3zM11 3h6v6h-6zM3 11h6v6H3zM11 11h6v6h-6z",
  sites: "M10 17s5-5 5-9a5 5 0 0 0-10 0c0 4 5 9 5 9zM10 6.5a1.5 1.5 0 1 1 0 3 1.5 1.5 0 0 1 0-3z",
  pods: "M3 4h14v4H3zM3 12h14v4H3zM6 6h.01M6 14h.01",
  vcenters: "M4 4h12v12H4zM7 7h6v6H7z",
  nutanix: "M4 4l5 6-5 6M16 4l-5 6 5 6M9 10h2",
  "esxi-hosts": "M3 4h14v5H3zM3 11h14v5H3zM6 6.5h.01M6 13.5h.01",
  "connection-servers": "M5 3h10v14H5zM8 6h4M8 9h4M10 14h.01",
  uags: "M10 2.5 16 5v5c0 4-3 6.5-6 7.5-3-1-6-3.5-6-7.5V5z",
  "global-desktops": "M3 4h14v9H3zM7 17h6M10 13v4",
  "global-apps": "M4 4h5v5H4zM11 4h5v5h-5zM4 11h5v5H4zM11 11h5v5h-5z",
  pools: "M3 6c0-1.5 3-2.5 7-2.5s7 1 7 2.5-3 2.5-7 2.5S3 7.5 3 6zM3 6v8c0 1.5 3 2.5 7 2.5s7-1 7-2.5V6",
  farms: "M3 4h6v12H3zM11 4h6v12h-6zM5 7h2M13 7h2",
  environment: "M3 6c0-1.5 3-2.5 7-2.5s7 1 7 2.5-3 2.5-7 2.5S3 7.5 3 6zM3 6v8c0 1.5 3 2.5 7 2.5s7-1 7-2.5V6M3 10c0 1.5 3 2.5 7 2.5s7-1 7-2.5",
  helpdesk: "M4 11V9a6 6 0 0 1 12 0v2M4 11h2.5v4H4zM13.5 11H16v4h-2.5zM16 15c0 1.5-1.5 2.5-4 2.5",
  monitoring: "M10 10m-1.5 0a1.5 1.5 0 1 0 3 0 1.5 1.5 0 1 0-3 0M6.5 6.5a5 5 0 0 0 0 7M13.5 6.5a5 5 0 0 1 0 7M4 4a8.5 8.5 0 0 0 0 12M16 4a8.5 8.5 0 0 1 0 12",
  settings: "M10 7a3 3 0 1 1 0 6 3 3 0 0 1 0-6zM10 2v2M10 16v2M2 10h2M16 10h2M4.3 4.3l1.4 1.4M14.3 14.3l1.4 1.4M4.3 15.7l1.4-1.4M14.3 5.7l1.4-1.4",
  about: "M5 3.5h7.5L15 6v10.5H5zM10 9.2v3.8M10 7v.01M7.5 6H12",
  monitor: "M3 4h14v9H3zM7 17h6M10 13v4",
  clusters: "M3 3h6v6H3zM11 3h6v6h-6zM7 11h6v6H7z",
  datastores: "M4 5c0-1 2.7-2 6-2s6 1 6 2v10c0 1-2.7 2-6 2s-6-1-6-2zM4 5c0 1 2.7 2 6 2s6-1 6-2M4 10c0 1 2.7 2 6 2s6-1 6-2",
  "rds-hosts": "M3 4h14v5H3zM3 11h14v5H3zM6 6.5h.01M6 13.5h.01",
  applications: "M4 4h5v5H4zM11 4h5v5h-5zM4 11h5v5H4zM11 11h5v5h-5z",
  machines: "M3 4h14v9H3zM7 17h6M10 13v4",
  services: "M10 3a3 3 0 1 1 0 6 3 3 0 0 1 0-6zM4 17c0-3 2.7-5 6-5s6 2 6 5",
  "entitled-groups": "M7 4a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5zM2.5 16c0-2.5 2-4.5 4.5-4.5s4.5 2 4.5 4.5M13.5 5a2.2 2.2 0 1 1 0 4.4M14.5 11.6c1.8.5 3 2.1 3 4.4",
  clients: "M5 3h10v14H5zM9 15h2",
  logon: "M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM10 6v4l3 2",
  infrastructure: "M3 3h14v5H3zM3 12h14v5H3zM6 5.5h.01M6 14.5h.01M9 5.5h5M9 14.5h5",
  profiles: "M4 4h12v12H4zM4 8h12M8 8v8",
  admin: "M10 7a3 3 0 1 1 0 6 3 3 0 0 1 0-6zM10 2v2M10 16v2M2 10h2M16 10h2M4.3 4.3l1.4 1.4M14.3 14.3l1.4 1.4M4.3 15.7l1.4-1.4M14.3 5.7l1.4-1.4"
};

/** Counts: page tabs ("Active (51)") and the Alarms menu item only ("Alarms (163)"). Other items never show a number. */
/** The only menu item with a count. */
const ALARMS_KEY = "alarms";
/** The only menu item with an alarm dot. */
const DOT_KEY = "problem-machines";

function Count({ b }: { b?: Badge }) {
  if (!b || b.count <= 0) return null;
  return (
    <span className={`hd-side__count hd-side__count--${b.level}`} aria-label={`${b.count} open`}>
      ({b.count > 999 ? "999+" : b.count})
    </span>
  );
}

/** A small dot (no number) when this item's objects had an alarm active today; red if any is critical, amber otherwise. */
function AlarmDot({ level }: { level?: "down" | "warn" }) {
  if (!level) return null;
  return <span className={`hd-side__adot hd-side__adot--${level}`} role="img" aria-label={level === "down" ? "Critical alarm today" : "Warning alarm today"} />;
}

function matches(n: TreeNode, f: string): boolean {
  return n.label.toLowerCase().includes(f) || (n.children ?? []).some((c) => matches(c, f));
}

function Chev({ open, label, onClick }: { open: boolean; label: string; onClick: () => void }) {
  return (
    <button type="button" className="hd-side__chev" aria-expanded={open} aria-label={`${open ? "Collapse" : "Expand"} ${label}`} onClick={onClick}>
      <svg viewBox="0 0 12 12" width="11" height="11" aria-hidden="true">
        <path d={open ? "M2.5 4.5 6 8l3.5-3.5" : "M4.5 2.5 8 6 4.5 9.5"} fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </button>
  );
}

function Branch({ node, depth, ctx, filter: outer }: { node: TreeNode; depth: number; ctx: Props; filter: string }) {
  const [own, setOwn] = useState("");
  const filter = outer || own.trim().toLowerCase();
  const hasKids = !!node.children?.length;
  const isOpen = hasKids && (ctx.open.has(node.key) || (!!filter && depth > 0));
  const lit =
    depth === 0
      ? ctx.active === node.key || !!node.pages?.includes(ctx.active)
      : node.plain && !node.href?.includes("/", 2)
        ? ctx.active === node.key || ctx.hash === node.href
        : !!node.href && ctx.hash === node.href;
  let kids = node.children ?? [];
  if (filter) kids = kids.filter((k) => matches(k, filter));
  const capped = node.cap && kids.length > node.cap ? kids.slice(0, node.cap) : kids;
  const more = kids.length - capped.length;
  // The menu is labels only. The Alarms item alone carries an open-alarm count: "Alarms (N)" with a dot on the bell, red when any is
  // critical, amber otherwise.
  const b: Badge | undefined = depth === 0 && node.key === ALARMS_KEY && node.count ? { count: node.count, level: node.countLevel === "down" ? "down" : "warn" } : undefined;
  // The only alarm dot is on Problem Machines; no parent, section or other item has one.
  const dot = node.key === DOT_KEY ? node.alarmDot : undefined;
  const toggle = () => ctx.onToggle(node.key, !isOpen);
  const cls =
    depth === 0
      ? `hd-side__item${lit ? " hd-side__item--active" : ""}`
      : `hd-tree__row${node.plain ? " hd-tree__row--plain" : ""}${lit ? " hd-tree__row--active" : ""}${node.muted ? " hd-tree__row--muted" : ""}${node.heading ? ` hd-tree__row--${node.heading}` : ""}`;
  return (
    <li>
      <div className={cls} style={depth === 0 ? undefined : { paddingLeft: 26 + (depth - 1) * 12 }}>
        {depth === 0 ? (
          <span className={`hd-side__iconwrap${b ? " hd-side__iconwrap--dot" : ""}`}>
            <ItemIcon id={node.key} />
          </span>
        ) : null}
        <a
          className={depth === 0 ? "hd-side__label hd-side__link" : "hd-tree__label"}
          aria-current={lit ? "page" : undefined}
          href={node.href}
          title={node.title ?? node.label}
          onClick={() => {
            if (node.env) ctx.onEnv(node.env);
            if (hasKids && !isOpen) ctx.onToggle(node.key, true);
          }}
        >
          {node.label}
        </a>
        {/* One fixed right-aligned column for the dot (or the Alarms count), then the chevron or an equal spacer, so every mark lines up. */}
        <span className="hd-side__mark">{b ? <Count b={b} /> : <AlarmDot level={dot} />}</span>
        {hasKids ? <Chev open={isOpen} label={node.label} onClick={toggle} /> : <span className="hd-side__chevsp" aria-hidden="true" />}
      </div>
      {isOpen && node.filter && !outer && kids.length > 8 ? (
        <input className="hd-tree__filter" placeholder="Filter" value={own} onChange={(e) => setOwn(e.target.value)} aria-label={`Filter ${node.label}`} />
      ) : null}
      {isOpen ? (
        <ul className="hd-tree__list">
          {capped.map((c) => (
            <Branch key={c.key} node={c} depth={depth + 1} ctx={ctx} filter={filter} />
          ))}
          {more > 0 && node.showAll ? (
            <li>
              <a className="hd-tree__more" href={node.showAll} style={{ paddingLeft: 26 + depth * 12 }} onClick={() => node.env && ctx.onEnv(node.env)}>
                Show all {kids.length}
              </a>
            </li>
          ) : null}
        </ul>
      ) : null}
    </li>
  );
}

export function sum(nodes: TreeNode[]): Badge | undefined {
  const n = nodes.reduce((t, x) => t + (x.count ?? 0), 0);
  if (!n) return undefined;
  return { count: n, level: nodes.some((x) => x.count && x.countLevel === "down") ? "down" : nodes.some((x) => x.count && x.countLevel === "warn") ? "warn" : "info" };
}

/** Left menu. Each group header folds its pages; a few pages expand further (Env > type > object, with health dots). Icons mode shows
 * one icon per group with its open-alarm count. */
export function Sidebar(props: Props) {
  const icons = props.mode === "icons";
  const flat = props.groups.filter((g) => g.items.length);
  return (
    <nav className={`hd-side hd-side--groups hd-side--flat${icons ? " hd-side--collapsed" : ""}`} aria-label="Main">
      {flat.map((g, gi) => (
        <div key={g.key} className={`hd-side__block${g.joined ? " hd-side__block--joined" : ""}${g.id === "bottom" ? " hd-side__block--bottom" : ""}`}>
          {gi > 0 && !g.joined ? <hr className="hd-side__rule" /> : null}
          <ul className="hd-side__list">
            {g.items.map((n) =>
              icons ? (
                <li key={n.key}>
                  <a href={n.href} className={`hd-side__item hd-side__item--icon${props.active === n.key ? " hd-side__item--active" : ""}`} title={n.label} aria-current={props.active === n.key ? "page" : undefined}>
                    <ItemIcon id={n.key} />
                    <span className="sr-only">{n.label}</span>
                    {n.key === ALARMS_KEY && n.count ? <span className="hd-side__dotbadge" aria-label={`${n.count} open`} /> : null}
                    {n.key === DOT_KEY && n.alarmDot ? <span className={`hd-side__adot hd-side__adot--icon hd-side__adot--${n.alarmDot}`} role="img" aria-label="Alarm today" /> : null}
                  </a>
                </li>
              ) : (
                <Branch key={n.key} node={n} depth={0} ctx={props} filter="" />
              )
            )}
          </ul>
        </div>
      ))}
      {props.onCollapse ? (
        <button type="button" className="hd-side__collapse hd-side__collapse--top" onClick={props.onCollapse} aria-label={icons ? "Expand menu" : "Collapse menu"} title={icons ? "Expand" : "Collapse"}>
          {icons ? "»" : "«"}
        </button>
      ) : null}
    </nav>
  );
}

export function ItemIcon({ id }: { id: string }) {
  return (
    <svg className="hd-side__icon" viewBox="0 0 20 20" width="16" height="16" aria-hidden="true">
      <path d={ICON[id] ?? ICON.overview} stroke="currentColor" strokeWidth="1.6" fill="none" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

/** Horizontal tabs inside a section. Secondary tabs sit under '⋯ More'. */
export function PageTabs({
  tabs,
  active,
  hrefFor,
  label,
  badges = {},
  small = false
}: {
  tabs: NavTab[];
  active?: string;
  hrefFor: (tab: string) => string;
  label: string;
  badges?: Partial<Record<string, Badge>>;
  small?: boolean;
}) {
  const [moreOpen, setMoreOpen] = useState(false);
  if (tabs.filter((t) => !t.hidden).length < 2) return null;
  const main = tabs.filter((t) => !t.more && !t.hidden);
  const extra = tabs.filter((t) => t.more && !t.hidden);
  const extraActive = extra.find((t) => t.id === active);
  return (
    <div className={small ? "hd-tabs hd-tabs--sub" : "hd-tabs"} role="tablist" aria-label={label}>
      {main.map((t) => (
        <a key={t.id} role="tab" href={hrefFor(t.id)} aria-selected={active === t.id} className={`hd-tabs__tab${active === t.id ? " hd-tabs__tab--active" : ""}`}>
          {t.label}
          <Count b={badges[t.id]} />
        </a>
      ))}
      {extra.length ? (
        <span className="hd-tabs__morewrap">
          <button
            type="button"
            role="tab"
            aria-selected={!!extraActive}
            aria-haspopup="menu"
            aria-expanded={moreOpen}
            className={`hd-tabs__tab${extraActive ? " hd-tabs__tab--active" : ""}`}
            onClick={() => setMoreOpen((v) => !v)}
            onBlur={() => window.setTimeout(() => setMoreOpen(false), 150)}
          >
            {extraActive ? extraActive.label : "⋯ More"} ▾
          </button>
          {moreOpen ? (
            <span className="hd-tabs__menu" role="menu">
              {extra.map((t) => (
                <a key={t.id} role="menuitem" href={hrefFor(t.id)} className="hd-tabs__menuitem">
                  {t.label}
                </a>
              ))}
            </span>
          ) : null}
        </span>
      ) : null}
    </div>
  );
}

export type ViewTab = { id: string; label: ReactNode; count?: number | null; href?: string; title?: string; disabled?: boolean };

/** The one tab look for in-page views. Page views use the main row; a view inside a view (or a scope) uses `small`. */
export function ViewTabs({ tabs, active, onPick, label, small = false, className }: {
  tabs: ViewTab[]; active: string; onPick?: (id: string) => void; label: string; small?: boolean; className?: string;
}) {
  return (
    <div className={["hd-tabs", small ? "hd-tabs--sub" : "", className ?? ""].join(" ").trim()} role="tablist" aria-label={label}>
      {tabs.map((t) => {
        const on = t.id === active;
        const cls = `hd-tabs__tab${on ? " hd-tabs__tab--active" : ""}`;
        const body = <>{t.label}{t.count != null ? <span className="hd-tabs__n">({t.count.toLocaleString()})</span> : null}</>;
        return t.href ? (
          <a key={t.id} role="tab" href={t.href} aria-selected={on} className={cls} title={t.title}>{body}</a>
        ) : (
          <button key={t.id} type="button" role="tab" aria-selected={on} className={cls} title={t.title} disabled={t.disabled} onClick={() => onPick?.(t.id)}>{body}</button>
        );
      })}
    </div>
  );
}
