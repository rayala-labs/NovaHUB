import type { TabId } from "./types";
import { LS_SESSION_FILTER } from "./types";

/** Machine to open on the Machines tab (e.g. from Infrastructure > Problem machines). */
export type MachineFocus = { id: string; name?: string };

export type NavRequest = {
  tab: TabId;
  sessionFilter?: string;
  machineFocus?: MachineFocus;
};

type Listener = (req: NavRequest) => void;

const listeners = new Set<Listener>();

const SS_MACHINE_FOCUS = "hd.web.machineFocus";

export function onNavigate(listener: Listener): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function navigateTo(req: NavRequest): void {
  if (req.sessionFilter != null) {
    try {
      sessionStorage.setItem(LS_SESSION_FILTER, req.sessionFilter);
    } catch {
      /* ignore */
    }
  }
  if (req.machineFocus) {
    try {
      sessionStorage.setItem(SS_MACHINE_FOCUS, JSON.stringify(req.machineFocus));
    } catch {
      /* ignore */
    }
  }
  listeners.forEach((l) => l(req));
  if (req.sessionFilter != null) {
    try {
      window.dispatchEvent(new CustomEvent("hd:session-filter", { detail: req.sessionFilter }));
    } catch {
      /* ignore */
    }
  }
  if (req.machineFocus) {
    try {
      window.dispatchEvent(new CustomEvent("hd:machine-focus", { detail: req.machineFocus }));
    } catch {
      /* ignore */
    }
  }
}

export function consumeSessionFilter(): string {
  try {
    const v = sessionStorage.getItem(LS_SESSION_FILTER) ?? "";
    sessionStorage.removeItem(LS_SESSION_FILTER);
    return v;
  } catch {
    return "";
  }
}

export function consumeMachineFocus(): MachineFocus | null {
  try {
    const raw = sessionStorage.getItem(SS_MACHINE_FOCUS);
    sessionStorage.removeItem(SS_MACHINE_FOCUS);
    if (!raw) return null;
    const v = JSON.parse(raw) as Partial<MachineFocus>;
    return typeof v.id === "string" && v.id ? { id: v.id, name: typeof v.name === "string" ? v.name : undefined } : null;
  } catch {
    return null;
  }
}
