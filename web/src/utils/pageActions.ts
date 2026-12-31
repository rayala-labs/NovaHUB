import { useEffect, useRef, useSyncExternalStore } from "react";
import type { ActionLink } from "../components/ListTable";

/**
 * Page Actions menu. Pages and tables register Refresh, CSV exports, and console links.
 * The shell shows Actions only when something was registered (Print only then). Empty pages hide the menu.
 * Registrations clear on unmount.
 */
export type PageActions = { onRefresh?: () => void; exports?: { label: string; run: () => void }[]; links?: ActionLink[] };

let seq = 0;
const regs = new Map<number, PageActions>();
const subs = new Set<() => void>();
let merged: PageActions = {};

function recompute() {
  const all = [...regs.values()];
  const refresh = all.filter((a) => a.onRefresh).map((a) => a.onRefresh!);
  merged = {
    onRefresh: refresh.length ? () => refresh.forEach((f) => f()) : undefined,
    exports: all.flatMap((a) => a.exports ?? []),
    links: all.flatMap((a) => a.links ?? []).filter((l, i, xs) => l.url && xs.findIndex((x) => x.url === l.url) === i)
  };
  subs.forEach((f) => f());
}

/** Register this component's actions. `actions` may change every render; only the latest is used. */
export function usePageActions(actions: PageActions | null) {
  const id = useRef(0);
  if (!id.current) id.current = ++seq;
  const latest = useRef(actions);
  latest.current = actions;
  const linkKey = (actions?.links ?? []).map((l) => l.url).join("|");
  const exportKey = (actions?.exports ?? []).map((e) => e.label).join("|");
  const has = !!actions;
  const hasRefresh = !!actions?.onRefresh;
  useEffect(() => {
    if (!has) return;
    const me = id.current;
    regs.set(me, {
      onRefresh: hasRefresh ? () => latest.current?.onRefresh?.() : undefined,
      exports: (latest.current?.exports ?? []).map((e, i) => ({ label: e.label, run: () => latest.current?.exports?.[i]?.run() })),
      links: latest.current?.links
    });
    recompute();
    return () => {
      regs.delete(me);
      recompute();
    };
  }, [has, hasRefresh, linkKey, exportKey]);
}

export function usePageActionsValue(): PageActions {
  return useSyncExternalStore((f) => (subs.add(f), () => subs.delete(f)), () => merged, () => merged);
}
