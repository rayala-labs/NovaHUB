import { convertServerStamp, serverLabel, stripZone, zoneLabel } from "./tz";

/** Appends the user's zone label to a time string unless it already ends with one (never "CT CT"). */
export function ct(v: string | null | undefined): string {
  if (!v) return "";
  return `${stripZone(convertServerStamp(v.trim()))} ${zoneLabel()}`; // Convert a Hub-zone stamp before relabelling
}

/** "2026-10-31 14:40[ CT]" -> "Oct 31, 2:40 PM CT". Other strings pass through via ct(). */
export function ctStamp(v: string | null | undefined): string {
  if (!v) return "";
  const raw = v.trim();
  v = /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2})?$/.test(raw) ? convertServerStamp(raw.replace("T", " ") + " " + serverLabel()) : convertServerStamp(raw);
  const m = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::\d{2})?(?: ([A-Z]{2,4}))?/.exec(v.trim());
  if (!m) return ct(v);
  const mon = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][+m[2] - 1];
  const h = +m[4];
  return `${mon} ${+m[3]}, ${h % 12 || 12}:${m[5]} ${h < 12 ? "AM" : "PM"} ${m[6] ?? zoneLabel()}`;
}
