/** Theme (light / dark / follow Windows), stored per browser and set on <html>. There is one density; a saved density value is
 * removed. */
export type ThemePref = "light" | "dark" | "system";

const LS_THEME = "hd.web.theme";
const LS_DENSITY_OLD = "hd.web.density";

export function loadTheme(): ThemePref {
  const v = safeGet(LS_THEME);
  return v === "dark" || v === "system" ? v : "light";
}

export function resolvedTheme(pref: ThemePref): "light" | "dark" {
  if (pref !== "system") return pref;
  return typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

/** Only the signed-in app shell reads these attributes; the sign-in pages keep their own navy look. */
export function applyPrefs(theme: ThemePref): void {
  const root = document.documentElement;
  root.setAttribute("data-theme", resolvedTheme(theme));
  root.removeAttribute("data-density");
  safeSet(LS_THEME, theme);
  try {
    localStorage.removeItem(LS_DENSITY_OLD);
  } catch {
    /* ignore */
  }
}

function safeGet(k: string): string | null {
  try {
    return localStorage.getItem(k);
  } catch {
    return null;
  }
}

function safeSet(k: string, v: string): void {
  try {
    localStorage.setItem(k, v);
  } catch {
    /* ignore */
  }
}
