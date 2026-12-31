import { createContext, useContext, type ReactNode } from "react";
import type { RuntimeCapabilities, RuntimeCapability } from "./api/client";

const AVAILABLE: RuntimeCapability = { available: true };
const RuntimeContext = createContext<RuntimeCapabilities | null>(null);

export function RuntimeProvider({ runtime, children }: { runtime?: RuntimeCapabilities; children: ReactNode }) {
  return <RuntimeContext.Provider value={runtime ?? null}>{children}</RuntimeContext.Provider>;
}

/** Missing capability data is a legacy Windows Hub and must preserve its existing UI. */
export function useRuntimeCapability(id: string): RuntimeCapability {
  return useContext(RuntimeContext)?.capabilities[id] ?? AVAILABLE;
}
