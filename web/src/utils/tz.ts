/** The signed-in user's display time zone (Preferences › Time zone), for every timestamp and the header clock.
 * "browser" = this browser's zone. Server times arrive as "yyyy-MM-dd HH:mm CT" in the Hub's display zone and are
 * re-expressed in the user's zone with a short label ("11:24 AM CT"). */
export type ZonePref = "browser" | "America/Chicago" | "America/New_York" | "UTC";
export const ZONE_OPTIONS: { id: ZonePref; label: string }[] = [
  { id: "browser", label: "Browser local" },
  { id: "America/Chicago", label: "Central (America/Chicago)" },
  { id: "America/New_York", label: "Eastern (America/New_York)" },
  { id: "UTC", label: "UTC" }
];
const LABELS: Record<string, string> = {
  "America/Chicago": "CT", "America/New_York": "ET", "America/Denver": "MT", "America/Phoenix": "MST", "America/Los_Angeles": "PT",
  "America/Anchorage": "AKT", "Pacific/Honolulu": "HT", UTC: "UTC", "Etc/UTC": "UTC", "Europe/London": "UK"
};

let pref: ZonePref = "browser";
let server = { zone: "America/Chicago", label: "CT" };
let version = 0;
const listeners = new Set<() => void>();

export function browserZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}
export function cleanZonePref(v: unknown): ZonePref {
  return ZONE_OPTIONS.some((o) => o.id === v) ? (v as ZonePref) : "browser";
}
export function setZonePref(p: unknown) {
  const n = cleanZonePref(p);
  if (n === pref) return;
  pref = n;
  version++;
  listeners.forEach((f) => f());
}
export function zonePref(): ZonePref {
  return pref;
}
export function onZoneChange(f: () => void) {
  listeners.add(f);
  return () => void listeners.delete(f);
}
export function zoneVersion() {
  return version;
}
export function setServerZone(zone: string, label: string) {
  if (zone && (zone !== server.zone || label !== server.label)) server = { zone, label: label || labelFor(zone) };
}
export function userZone(): string {
  return pref === "browser" ? browserZone() : pref;
}
export function labelFor(zone: string, at: Date = new Date()): string {
  if (LABELS[zone]) return LABELS[zone];
  try {
    const p = new Intl.DateTimeFormat("en-US", { timeZone: zone, timeZoneName: "short" }).formatToParts(at).find((x) => x.type === "timeZoneName");
    return p?.value ?? zone;
  } catch {
    return zone;
  }
}
export function zoneLabel(): string {
  return labelFor(userZone());
}

const cache = new Map<string, Intl.DateTimeFormat>();
function intl(zone: string, opts: Intl.DateTimeFormatOptions) {
  const k = zone + JSON.stringify(opts);
  let f = cache.get(k);
  if (!f) {
    try {
      f = new Intl.DateTimeFormat("en-US", { ...opts, timeZone: zone });
    } catch {
      f = new Intl.DateTimeFormat("en-US", { ...opts, timeZone: "UTC" });
    }
    cache.set(k, f);
  }
  return f;
}
/** Drop-in for new Intl.DateTimeFormat("en-US", {timeZone: "America/Chicago", ...}): follows the user's zone. */
export function tzFmt(opts: Intl.DateTimeFormatOptions) {
  return {
    format: (t: number | Date) => intl(userZone(), opts).format(t),
    formatToParts: (t: number | Date) => intl(userZone(), opts).formatToParts(t)
  };
}

function offsetMs(t: number, zone: string): number {
  const p = intl(zone, { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" }).formatToParts(t);
  const g = (k: string) => +(p.find((x) => x.type === k)?.value ?? 0);
  return Date.UTC(g("year"), g("month") - 1, g("day"), g("hour") % 24, g("minute"), g("second")) - Math.floor(t / 1000) * 1000;
}
/** Wall time in `zone` -> epoch ms. */
export function wallToEpoch(y: number, mo: number, d: number, h: number, mi: number, s: number, zone: string): number {
  const guess = Date.UTC(y, mo - 1, d, h, mi, s);
  let t = guess - offsetMs(guess, zone);
  t = guess - offsetMs(t, zone);
  return t;
}
const pad = (n: number) => String(n).padStart(2, "0");
/** epoch -> "yyyy-MM-dd HH:mm[:ss] LBL" in the user's zone. */
export function stamp(t: number, seconds = false): string {
  const z = userZone();
  const p = intl(z, { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" }).formatToParts(t);
  const g = (k: string) => p.find((x) => x.type === k)?.value ?? "";
  return `${g("year")}-${g("month")}-${g("day")} ${pad(+g("hour") % 24)}:${g("minute")}${seconds ? ":" + g("second") : ""} ${labelFor(z, new Date(t))}`;
}

const SERVER_RE = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))? ([A-Z]{2,4})$/;
/** "2026-11-02 11:24 CT" (Hub display zone) -> the same instant in the user's zone; other strings unchanged. */
export function convertServerStamp(v: string): string {
  const m = SERVER_RE.exec(v);
  if (!m) return convertServerClock(v);
  if (m[7] !== server.label) return v;
  const z = userZone();
  if (z === server.zone) return v;
  const t = wallToEpoch(+m[1], +m[2], +m[3], +m[4], +m[5], +(m[6] ?? 0), server.zone);
  return stamp(t, m[6] !== undefined);
}
const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const CLOCK_RE = /^(?:(Mon|Tue|Wed|Thu|Fri|Sat|Sun) )?(\d{2}):(\d{2}) ([A-Z]{2,4})$/;
/** Whole hours between the user's zone and the Hub zone right now (ET vs CT = +1). */
export function hourShift(now: number = Date.now()): number {
  return Math.round((offsetMs(now, userZone()) - offsetMs(now, server.zone)) / 3600000);
}
/** "10:00 CT" / "Tue 10:00 CT" (Hub zone, no date) -> the user's zone ("11:00 ET" / "Tue 11:00 ET"). */
export function convertServerClock(v: string): string {
  const m = CLOCK_RE.exec(v);
  if (!m || m[4] !== server.label) return v;
  if (userZone() === server.zone) return v;
  let h = +m[2] + hourShift();
  let d = m[1] ? DAYS.indexOf(m[1]) : -1;
  if (d >= 0) d = (((d + Math.floor(h / 24)) % 7) + 7) % 7;
  h = ((h % 24) + 24) % 24;
  return `${d >= 0 ? DAYS[d] + " " : ""}${pad(h)}:${m[3]} ${zoneLabel()}`;
}
/** A weekday x hour grid bucketed in the Hub zone, re-bucketed to the user's zone (rows Mon..Sun, cols 00..23). */
export function shiftHourGrid<T>(values: T[][]): T[][] {
  const s = userZone() === server.zone ? 0 : hourShift();
  if (!s || values.length !== 7 || values.some((r) => r.length !== 24)) return values;
  const out = values.map((r) => r.slice());
  for (let d = 0; d < 7; d++)
    for (let h = 0; h < 24; h++) {
      const t = d * 24 + h + s, nd = ((Math.floor(t / 24) % 7) + 7) % 7, nh = ((t % 24) + 24) % 24;
      out[nd][nh] = values[d][h];
    }
  return out;
}
/** "Time" -> "Time (ET)": the zone comes from the one formatter, never typed into a label. Axes and inputs only. */
export function zoned(label: string): string {
  return `${label} (${zoneLabel()})`;
}
/** A datetime-local value typed in the user's zone -> the same instant as Hub-zone wall time "yyyy-MM-ddTHH:mm". */
export function userWallToServer(v: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(v || "");
  if (!m || userZone() === server.zone) return v;
  const t = wallToEpoch(+m[1], +m[2], +m[3], +m[4], +m[5], 0, userZone());
  const p = intl(server.zone, { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).formatToParts(t);
  const g = (k: string) => p.find((x) => x.type === k)?.value ?? "";
  return `${g("year")}-${g("month")}-${g("day")}T${pad(+g("hour") % 24)}:${g("minute")}`;
}
/** Rewrites every Hub-zone stamp in an API response (tables, details, charts). */
export function convertTree<T>(v: T): T {
  if (userZone() === server.zone) return v;
  const walk = (x: unknown): unknown => {
    if (typeof x === "string") return (x.length >= 19 && x.length <= 26) || (x.length >= 8 && x.length <= 14) ? convertServerStamp(x) : x;
    if (Array.isArray(x)) {
      for (let i = 0; i < x.length; i++) x[i] = walk(x[i]);
      return x;
    }
    if (x && typeof x === "object") {
      const o = x as Record<string, unknown>;
      for (const k of Object.keys(o)) o[k] = walk(o[k]);
      return o;
    }
    return x;
  };
  return walk(v) as T;
}
/** Strips a trailing zone label (any) so callers can add the user's: never "CT CT". */
export function stripZone(v: string): string {
  let s = v.trim();
  for (let m = /\s+([A-Z]{2,4}|[A-Z]{3}[+-]\d+)$/.exec(s); m && m[1] !== "AM" && m[1] !== "PM"; m = /\s+([A-Z]{2,4}|[A-Z]{3}[+-]\d+)$/.exec(s)) s = s.slice(0, m.index);
  return s;
}
/** ISO-ish "2026-10-31T21:55:00" (Hub zone wall time) -> user-zone stamp. */
export function fmtIso(v: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})/.exec(v);
  if (!m) return v;
  if (/[zZ]|[+-]\d{2}:?\d{2}$/.test(v)) return stamp(new Date(v).getTime());
  return stamp(wallToEpoch(+m[1], +m[2], +m[3], +m[4], +m[5], 0, server.zone));
}
export const serverLabel = () => server.label;

/** Epoch ms of today's midnight in the user's time-zone preference. */
export function midnightMs(now: number = Date.now()): number {
  const zone = userZone();
  const p = Object.fromEntries(new Intl.DateTimeFormat("en-US", { timeZone: zone, year: "numeric", month: "2-digit", day: "2-digit" }).formatToParts(new Date(now)).map((x) => [x.type, x.value]));
  return wallToEpoch(Number(p.year), Number(p.month), Number(p.day), 0, 0, 0, zone);
}
