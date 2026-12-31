/** Chart palette: light cyan, blue, violet, periwinkle, green, amber, grey, teal, pink, coral. Readable in light and dark. */
export const PALETTE = ["#5CCDE6", "#5B9BD5", "#B276D1", "#7F86D6", "#8CC152", "#F6BB42", "#A9A9A9", "#48CFAD", "#EC87C0", "#FC6E51"];
export const STATUS_COLOR: Record<string, string> = { ok: "#7CB342", warn: "#F5A623", down: "#E53935", unknown: "#A9A9A9" };
/** Activity line colours per metric. */
export const METRIC_COLOR: Record<string, string> = {
  sessions: "var(--series-3, #1F3A68)", total: "var(--series-3, #1F3A68)", blast: "#2F80ED", pcoip: "#F2994A", tunnel: "#27AE9F", rdp: "#9B51E0",
  active: "#5AA02C", disconnected: "#9AA5B5", problems: "#E2B93B", alarms: "#E53935", load: "#5B9BD5", free: "#8CC152",
  cpu: "#2F80ED", memory: "#9B51E0", mem: "#9B51E0", connected: "#5AA02C", other: "#A9A9A9",
  actprov: "#2F80ED", actpower: "#F2994A", actimage: "#9B51E0", acterror: "#E53935"
};
/** Same colour for the same series everywhere (by key or label). */
export const seriesColor = (k?: string | null) => (k ? METRIC_COLOR[k.toLowerCase().replace(/[^a-z]/g, "")] : undefined);
export const color = (i: number) => PALETTE[i % PALETTE.length];

/** 1/2/5 x 10^n step; integer steps (min 1) unless the axis is fractional. */
export function niceStep(raw: number, integer = true) {
  if (!(raw > 0)) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(raw)));
  const n = raw / p;
  const s = (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p;
  return integer ? Math.max(1, Math.round(s)) : s;
}
/** Evenly spaced 'nice' ticks from 0, never duplicated; returns [max, ticks]. */
export function niceTicks(v: number, count = 4, integer = true): [number, number[]] {
  const step = niceStep((v > 0 ? v : 1) / count, integer);
  const max = Math.max(step, Math.ceil((v > 0 ? v : 0) / step) * step);
  const out: number[] = [];
  for (let t = 0; t <= max + step / 1e6; t += step) out.push(Math.round(t * 1e6) / 1e6);
  return [max, out];
}

export function niceMax(v: number) {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  const n = v / p;
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p;
}

export function downloadText(name: string, text: string, type = "text/csv") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function csvCell(v: unknown): string {
  if (v === null || v === undefined) return "";
  let s = String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function toCsv(head: string[], rows: unknown[][]): string {
  return [head, ...rows].map((r) => r.map(csvCell).join(",")).join("\r\n") + "\r\n";
}

/** Saves an inline SVG as a PNG (white or page background). */
export function downloadSvgPng(svg: SVGSVGElement | null, name: string) {
  if (!svg) return;
  const clone = svg.cloneNode(true) as SVGSVGElement;
  const box = svg.getBoundingClientRect();
  clone.setAttribute("width", String(box.width));
  clone.setAttribute("height", String(box.height));
  const cs = getComputedStyle(document.documentElement);
  clone.style.color = cs.getPropertyValue("--ink") || "#16181d";
  const data = new XMLSerializer().serializeToString(clone);
  const img = new Image();
  img.onload = () => {
    const c = document.createElement("canvas");
    c.width = box.width * 2;
    c.height = box.height * 2;
    const g = c.getContext("2d");
    if (!g) return;
    g.fillStyle = getComputedStyle(document.body).backgroundColor || "#fff";
    g.fillRect(0, 0, c.width, c.height);
    g.scale(2, 2);
    g.drawImage(img, 0, 0);
    const a = document.createElement("a");
    a.href = c.toDataURL("image/png");
    a.download = name;
    a.click();
  };
  img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(data);
}
