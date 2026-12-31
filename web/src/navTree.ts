import type { InfraTreeEnv, InfraTreeResponse, ReachLevel } from "./api/reachTypes";
import { detailHref, hashFor, hashWith, tabsFor, type DetailKind, type NavGroup, type NavItem } from "./nav";
import { envMatch, type EnvScope, type Scope } from "./scope";
import { podSiteOf } from "./scope";

/** One sidebar row. Leaves link somewhere; branches expand. Navigation only: details live in the page tabs. */
export type TreeNode = {
  key: string;
  label: string;
  href?: string;
  /** Health dot: ok / warn / down / unknown. Omitted = no dot. */
  level?: ReachLevel;
  count?: number;
  countLevel?: "down" | "warn" | "info";
  /** An alarm on this item's objects was active today (open now or seen since local midnight). No number. */
  alarmDot?: "down" | "warn";
  children?: TreeNode[];
  /** Show at most this many children, then a 'Show all' link. */
  cap?: number;
  showAll?: string;
  /** A small filter box for this branch (long lists). */
  filter?: boolean;
  /** Set the Env scope when this row is clicked. */
  env?: EnvScope;
  muted?: boolean;
  title?: string;
  /** Heading rows (not servers): "type" = vCenters / ESXi Hosts, "pod" = the pod name above its servers. Each has its own style. */
  heading?: "type" | "pod";
  /** Plain indented child (a view of its parent page): no dot, no count. */
  plain?: boolean;
  /** Page ids under a group header, so the header stays lit for any of them. */
  pages?: string[];
};

export const TREE_CAP = 15;
const ITEM_KIND: Record<string, DetailKind> = {
  pod: "pod", cs: "cs", uag: "uag", vcenter: "vcenter", esxi: "esxi", pool: "pool", farm: "farm", datastore: "datastore", ge: "ge"
};
const TYPE_PERMISSION: Record<string, string> = {
  pods: "infrastructure.read", "connection-servers": "infrastructure.read", uags: "insights.read", vcenters: "infrastructure.read",
  pools: "capacity.read", farms: "capacity.read", datastores: "capacity.read", global: "insights.read"
};

type AlarmLite = { level: string; podName: string };
type Badges = Partial<Record<string, { count: number; level: "down" | "warn" | "info" }>>;
export type AlarmDots = Partial<Record<string, "down" | "warn">>;

/** `joined`: no divider above (Overview, Infrastructure and Environment form one block). */
export type SidebarGroup = { key: string; id: string; label: string; items: TreeNode[]; joined?: boolean };

/** Pages whose views are listed in the sidebar instead of an in-page tab row. */
export const SIDEBAR_TABS = new Set(["reports", "overview", "environment", "monitoring", "monitoring"]);
const JOINED = new Set(["infrastructure", "resources"]);

/** The sidebar for one user: groups and pages. A few pages can expand (optional, collapsed by default): Health, Capacity and UAGs
 * into Env > type > object with health dots; Alarms into severity and Env. */
export function buildNavTree(
  groups: NavGroup[],
  can: (p: string) => boolean,
  opts: { infra?: InfraTreeResponse | null; alarms?: AlarmLite[] | null; badges: Badges; envCounts?: Partial<Record<string, number>>; scope?: Scope; dots?: AlarmDots }
): SidebarGroup[] {
  return groups.map((g) => {
    const items = g.items.map((item) => {
      const b = opts.badges[item.id];
      const dots = opts.dots ?? {};
      const node: TreeNode = { key: item.id, label: item.label, href: hashFor({ page: item.id }), count: b?.count, countLevel: b?.level, alarmDot: dots[item.id] };
      if (SIDEBAR_TABS.has(item.id)) node.children = tabsFor(item, can).filter((t) => !t.hidden).map((t) => ({
        key: `${item.id}/${t.id}`, label: t.label, href: hashFor({ page: item.id, tab: t.id }), plain: true, alarmDot: dots[`${item.id}/${t.id}`]
      }));
      else if (item.tree?.[0] === "sites") node.children = siteChildren(opts.infra);
      else if (item.tree) (node.children = infraChildren(item, opts.infra, can, opts.scope ?? { env: "all", pod: "all" })), (node.filter = true);
      if (node.children && node.children.length === 0) node.children = undefined;
      return node;
    });
    // Infrastructure: one bold header; its pages sit under it as plain rows that expand into the servers (ENV / POD filtered).
    const wrapped: TreeNode[] = g.id === "infrastructure" && items.length
      ? [{ key: "infrastructure", label: g.label || "Infrastructure", href: items[0].href, pages: items.map((i) => i.key), children: items.map((i) => ({ ...i, plain: true, heading: "type" as const }))}]
      : items;
    return { key: "g:" + g.id, id: g.id, label: "", items: wrapped, joined: JOINED.has(g.id) };
  });
}

/** Sites > pods, grouped by the Horizon site name discovered from each onboarded pod; each site has the worst health of its pods. */
export function siteChildren(infra?: InfraTreeResponse | null): TreeNode[] {
  const sites = new Map<string, TreeNode>();
  for (const e of infra?.envs ?? []) {
    const pods = e.types.find((t) => t.id === "pods")?.items ?? [];
    for (const p of pods) {
      const site = (p as { siteName?: string | null }).siteName || podSiteOf(p.name)?.site || "Horizon";
      const n = sites.get(site) ?? { key: "sites/" + site, label: site, href: hashWith({ page: "environment", tab: "pods" }, { site }), level: "ok" as ReachLevel, children: [] };
      n.children!.push({ key: `sites/${site}/${p.id}`, label: `${p.name}`, href: detailHref("pod", p.id), level: p.level, count: p.alarms, title: e.label });
      n.level = worst([n.level ?? "unknown", p.level]);
      sites.set(site, n);
    }
  }
  return [...sites.values()];
}

export function alarmChildren(can: (p: string) => boolean, alarms?: AlarmLite[] | null): TreeNode[] {
  if (!can("alarms.read")) return [];
  const list = alarms ?? [];
  const n = (f: (a: AlarmLite) => boolean) => list.filter(f).length;
  const href = (sub?: string) => hashFor({ page: "alarms", tab: "active", sub });
  const nodes: TreeNode[] = [
    { key: "alarms/down", label: "Critical", href: href("down"), level: n((a) => a.level === "down") ? "down" : "ok", count: n((a) => a.level === "down"), countLevel: "down" },
    { key: "alarms/warn", label: "Warning", href: href("warn"), level: n((a) => a.level === "warn") ? "warn" : "ok", count: n((a) => a.level === "warn"), countLevel: "warn" }
  ];
  return nodes;
}

/** Registry id of a pod (by pod name or key), so the header Pod filter can narrow the sidebar too. */
function siteOf(pod: string | null | undefined, _restricted: boolean): string | null {
  return podSiteOf(pod)?.id ?? null;
}

/** Components › the actual servers with health dots. Lists every configured server of every pod and env: the header ENV / POD filter
 * narrows the pages, not the menu. Items are grouped under a small pod heading; the pods in the current scope come first. One type
 * (UAGs) lists servers directly; several types (Connection Servers, vCenters, ...) get a row each. */
type PodItems = { pod: string; inScope: boolean; items: TreeNode[] };

function podLabel(pod: string | null | undefined): string {
  return podSiteOf(pod)?.title ?? (pod || "Other");
}

function podInScope(pod: string | null | undefined, envId: string, scope: Scope): boolean {
  const site = siteOf(pod, false);
  if (scope.pod !== "all") return !!site && site === scope.pod;
  return envMatch(scope.env, envId);
}

/** Items grouped by pod: a muted pod heading row, then its servers (in-scope pods first, then by name). */
export function groupByPod(groups: PodItems[], keyBase: string): TreeNode[] {
  const merged = new Map<string, PodItems>();
  for (const g of groups) {
    const k = g.pod.toLowerCase();
    const m = merged.get(k) ?? { pod: g.pod, inScope: false, items: [] };
    m.inScope = m.inScope || g.inScope;
    m.items.push(...g.items);
    merged.set(k, m);
  }
  const list = [...merged.values()].filter((g) => g.items.length).sort((a, b) => Number(b.inScope) - Number(a.inScope) || a.pod.localeCompare(b.pod));
  if (list.length <= 1) return list[0]?.items ?? [];
  return list.flatMap((g) => [
    { key: `${keyBase}/pod:${g.pod}`, label: g.pod, plain: true, muted: true, heading: "pod", title: `${g.pod} · ${g.items.length}` + (g.inScope ? "" : " · outside the ENV / POD filter") } as TreeNode,
    ...g.items
  ]);
}

function infraChildren(item: NavItem, infra: InfraTreeResponse | null | undefined, can: (p: string) => boolean, scope: Scope): TreeNode[] {
  const wanted = item.tree ?? [];
  const byType = new Map<string, { t: InfraTreeEnv["types"][number]; groups: Map<string, PodItems>; seen: Set<string> }>();
  for (const e of infra?.envs ?? []) {
    for (const t of e.types) {
      if (!wanted.includes(t.id) || !can(TYPE_PERMISSION[t.id] ?? "infrastructure.read")) continue;
      const slot = byType.get(t.id) ?? { t, groups: new Map<string, PodItems>(), seen: new Set<string>() };
      for (const i of t.items) {
        if (item.treeKind && i.kind !== item.treeKind) continue;
        const key = `${item.id}/${t.id}/${i.kind}:${i.pod ?? ""}:${i.id}`; // The same datastore / host id can exist in two pods
        if (slot.seen.has(key)) continue;
        slot.seen.add(key);
        const pod = podLabel(i.pod);
        const g = slot.groups.get(pod.toLowerCase()) ?? { pod, inScope: false, items: [] };
        g.inScope = g.inScope || podInScope(i.pod, e.id, scope);
        g.items.push({
          key,
          label: i.name,
          href: detailHref(ITEM_KIND[i.kind] ?? "cs", i.id),
          level: i.level,
          count: i.alarms,
          title: [i.fqdn, i.pod, e.label, i.detail].filter(Boolean).join(" · ") || undefined
        });
        slot.groups.set(pod.toLowerCase(), g);
      }
      byType.set(t.id, slot);
    }
  }
  const types = [...byType.values()].map(({ t, groups }) => {
    const all = [...groups.values()];
    return { t, items: all.flatMap((g) => g.items), nodes: groupByPod(all, `${item.id}/${t.id}`) };
  });
  if (types.length === 1) return types[0].nodes;
  return types.map(({ t, items, nodes }) => ({
    key: `${item.id}/${t.id}`,
    label: t.label,
    heading: "type",
    href: hashFor({ page: item.id, tab: t.tab }),
    level: items.length ? worst(items.map((x) => x.level ?? "unknown")) : undefined,
    count: items.reduce((n, x) => n + (x.count ?? 0), 0),
    muted: items.length === 0,
    title: items.length ? `${items.length}` : t.note ?? (infra?.updatedCt ? "None reported" : "Waiting for the first health poll"),
    cap: TREE_CAP + Math.max(0, nodes.length - items.length), // pod heading rows don't use up the cap
    showAll: hashFor({ page: item.id, tab: t.tab }),
    children: nodes.length ? nodes : undefined
  }));
}

function worst(levels: ReachLevel[]): ReachLevel {
  return levels.includes("down") ? "down" : levels.includes("warn") ? "warn" : levels.includes("ok") ? "ok" : "unknown";
}

/** Worst of several alarm dots. */
export function dotOf(levels: (string | undefined | null)[]): "down" | "warn" | undefined {
  return levels.includes("down") ? "down" : levels.some((l) => l === "warn") ? "warn" : undefined;
}

/** Only Problem Machines gets an alarm dot; the Alarms item has its flag and count. No dots on parents, sections or any other item. */
export const DOT_KINDS: Record<string, string[]> = {
  "problem-machines": ["machine"]
};

/** One dot per menu item from the alarms active today (already ENV / POD scoped): red if any is critical, else amber. */
export function alarmDots(alarms: { level: string; objectKind: string }[]): AlarmDots {
  const out: AlarmDots = {};
  for (const [key, kinds] of Object.entries(DOT_KINDS)) {
    const d = dotOf(alarms.filter((a) => kinds.includes((a.objectKind || "").toLowerCase())).map((a) => (a.level === "down" ? "down" : "warn")));
    if (d) out[key] = d;
  }
  return out;
}
