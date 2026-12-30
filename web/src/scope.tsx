import { createContext, useContext, useSyncExternalStore } from "react";

/** The onboarded Horizon pods, discovered at run time from the Reach APIs (no names in code). id = the pod's siteKey (configured key,
 * else the pod ID); site = the Horizon site name; restricted = set from the environment's name. */
export type PodSite = { id: string; title: string; short: string; site: string; restricted: boolean; env: string };

type PodLike = { podId?: string | null; podName?: string | null; siteKey?: string | null; siteName?: string | null; restricted?: boolean | null; env?: string | null };

/** User-defined environments from the server. */
let envNames: string[] = [];
const podEnv = new Map<string, string>();

let known: PodSite[] = [];
const listeners = new Set<() => void>();

export function restrictedOf(name: string | null | undefined): boolean {
  // Only when the environment itself has this name; never guessed from the pod name.
  return (name ?? "").trim().toLowerCase() === "restricted";
}

/** Merge pods from any Reach response into the registry (stable order: first seen). */
export function setKnownPods(pods: PodLike[] | null | undefined): void {
  if (!pods?.length) return;
  let changed = false;
  const next = [...known];
  for (const p of pods) {
    const id = p.podId || p.podName || p.siteKey; // one entry per pod (two pods may share a site key)
    if (!id) continue;
    const name = p.podName || id;
    const env = podEnv.get(name.toLowerCase()) || p.env || "";
    const entry: PodSite = { id, title: name, short: name, site: p.siteName || name, restricted: env === "Restricted", env };
    const i = next.findIndex((x) => x.id === id);
    if (i < 0) { next.push(entry); changed = true; }
    else if (JSON.stringify(next[i]) !== JSON.stringify(entry)) { next[i] = entry; changed = true; }
  }
  if (changed) {
    known = next;
    listeners.forEach((l) => l());
  }
}

/** Stored environments and pod Envs (from /api/monitoring/environments). */
export function setEnvironments(names: string[] | null | undefined, pods?: { name: string; env: string }[] | null): void {
  let changed = false;
  if (names) {
    const next = [...new Set(names.filter(Boolean))];
    if (next.join("|") !== envNames.join("|")) { envNames = next; changed = true; }
  }
  for (const p of pods ?? []) {
    if (p?.name && p.env && podEnv.get(p.name.toLowerCase()) !== p.env) { podEnv.set(p.name.toLowerCase(), p.env); changed = true; }
  }
  if (!changed) return;
  known = known.map((k) => {
    const env = podEnv.get(k.title.toLowerCase()) ?? k.env;
    return env === k.env ? k : { ...k, env, restricted: env === "Restricted" };
  });
  listeners.forEach((l) => l());
}

/** Stored Env of a pod (by name or site key); the row's own Env until the pod is known. */
export function envOfPod(name: string | null | undefined, own?: string | null): string {
  if (name) {
    const e = podEnv.get(name.toLowerCase());
    if (e) return e;
    const k = name.toLowerCase();
    const p = known.find((s) => s.id.toLowerCase() === k || s.title.toLowerCase() === k);
    if (p) return p.env;
  }
  if (own) return own;
  return "";
}

/** Every environment: the stored list plus any Env seen on a pod. */
export function envList(): string[] {
  const out = [...envNames];
  for (const p of known) if (p.env && !out.some((x) => x.toLowerCase() === p.env.toLowerCase())) out.push(p.env);
  return out;
}

export function useEnvList(): string[] {
  usePodSites();
  return envList();
}

/** True when a row's Env is inside the Env filter. */
export function envMatch(env: EnvScope, rowEnv: string | null | undefined): boolean {
  return env === "all" || (rowEnv ?? "").toLowerCase() === env.toLowerCase();
}

export function knownPods(): PodSite[] {
  return known;
}

export function usePodSites(): PodSite[] {
  return useSyncExternalStore((l) => { listeners.add(l); return () => listeners.delete(l); }, () => known, () => known);
}

/** The registry entry for a pod name or site key. */
export function podSiteOf(nameOrKey: string | null | undefined): PodSite | undefined {
  if (!nameOrKey) return undefined;
  const k = nameOrKey.toLowerCase();
  return known.find((p) => p.id.toLowerCase() === k || p.title.toLowerCase() === k);
}

/** "all" or a user-defined environment name. */
export type EnvScope = string;
export type Scope = { env: EnvScope; pod: string /* "all" or a PodSite id */ };

/** Env filter options: All, then each stored environment. */
export function envOptions(): { id: EnvScope; label: string; title: string }[] {
  return [{ id: "all", label: "All environments", title: "All environments" }, ...envList().map((e) => ({ id: e, label: e, title: e }))];
}

export function envLabel(env: EnvScope): string {
  return env === "all" ? "All environments" : env;
}

export function podsForEnv(env: EnvScope): PodSite[] {
  return known.filter((p) => envMatch(env, p.env));
}

/** True when a pod (by site id) is inside the current Env / Pod scope. A pod not yet in the registry is never hidden: it counts under
 *  the Env given (from the server), else under All. */
export function inScope(scope: Scope, siteId: string | null | undefined, env?: string | null): boolean {
  if (!siteId) return scope.pod === "all" && (scope.env === "all" || envMatch(scope.env, env));
  const p = known.find((s) => s.id === siteId || s.title === siteId);
  if (!p) return scope.pod === "all" && (scope.env === "all" || envMatch(scope.env, env ?? envOfPod(siteId)));
  if (scope.pod !== "all") return p.id === scope.pod;
  return envMatch(scope.env, p.env);
}

export function scopeLabel(scope: Scope): string {
  if (scope.pod !== "all") return known.find((p) => p.id === scope.pod)?.short ?? scope.pod;
  return scope.env === "all" ? "All pods" : `${scope.env} pods`;
}

const LS_SCOPE = "hd.web.scope";

export function loadScope(): Scope {
  try {
    const v = JSON.parse(localStorage.getItem(LS_SCOPE) ?? "null") as Partial<Scope> | null;
    const raw = typeof v?.env === "string" ? v.env : "all";
    const env: EnvScope = raw || "all";
    const pod = typeof v?.pod === "string" && v.pod ? v.pod : "all";
    return { env, pod };
  } catch {
    return { env: "all", pod: "all" };
  }
}

export function saveScope(s: Scope): void {
  try {
    localStorage.setItem(LS_SCOPE, JSON.stringify(s));
  } catch {
    /* ignore */
  }
}

export const ScopeContext = createContext<Scope>({ env: "all", pod: "all" });
export const useScope = (): Scope => useContext(ScopeContext);
