import type { ChangeCategory, ChangeItem } from "../api/reachTypes";
import { detailHref, hashFor, hashWith, type DetailKind } from "../nav";
import type { Marker } from "./LineChart";
import { STATUS_COLOR } from "./palette";

/** Change categories -> colour, where a change links to, and change markers for the Activity charts. */
export const CHANGE_COLOR: Record<ChangeCategory, string> = {
  image: "#7F86D6", pool: "#5B9BD5", maintenance: "#F6BB42", config: "#48CFAD", settings: "#B276D1", alarm: STATUS_COLOR.down
};
const ALARM_KIND: Record<string, DetailKind> = {
  pod: "pod", "connection-server": "cs", cs: "cs", uag: "uag", gateway: "uag", pool: "pool", farm: "farm", "rds-host": "rds", rds: "rds",
  datastore: "datastore", "virtual-center": "vcenter", vcenter: "vcenter", "esxi-host": "esxi", esxi: "esxi"
};
export function changeHref(c: ChangeItem): string | undefined {
  if (c.category === "alarm") {
    const k = c.objectKind ? ALARM_KIND[c.objectKind] : undefined;
    return k && c.objectId ? detailHref(k, c.objectId, "alarms") : hashFor({ page: "alarms", tab: "active", sub: "recent" });
  }
  if (c.category === "settings") return hashFor({ page: "settings", tab: "access", sub: "audit" });
  // Machines and pools open their own pages (only user names go to the Help Desk)
  if (c.machine) return detailHref("machine", c.machine);
  if (c.pool) return hashWith({ page: "environment", tab: "pools" }, { q: c.pool });
  return undefined;
}
export function changeMarkers(items: ChangeItem[], on: Set<ChangeCategory> | null = null): Marker[] {
  return items.filter((c) => !on || on.has(c.category)).map((c) => ({ t: c.t, label: `${c.categoryLabel}: ${c.title}`, color: CHANGE_COLOR[c.category], href: changeHref(c) }));
}

