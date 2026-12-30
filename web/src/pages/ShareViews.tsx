import type { ReactNode } from "react";
import { ListTable, type Col } from "../components/ListTable";
import type { HousekeepingSampleRow, HousekeepingSummary } from "../types";
import { fmtIso } from "../utils/tz";

export type Entry = { name: string; path: string; isDirectory: boolean; length?: number; lastWrite?: string };

const ENTRY_COLS: Col<Entry>[] = [
  { key: "name", label: "Name", value: (r) => r.name },
  { key: "type", label: "Type", value: (r) => (r.isDirectory ? "Folder" : "File") },
  { key: "size", label: "Size", value: (r) => r.length ?? null, render: (r) => (r.length != null ? r.length.toLocaleString() : "–"), num: true },
  { key: "mod", label: "Modified", value: (r) => r.lastWrite ?? null, render: (r) => (r.lastWrite ? fmtIso(r.lastWrite) : "–") },
];

/** A share listing (DEM, FSLogix) as a standard list. */
export function ShareTable({ id, title, root, rows, busy, tools }: { id: string; title: string; root?: string | null; rows: Entry[]; busy: boolean; tools?: ReactNode }) {
  return (
    <section className="pr-table">
      <h3 className="pr-table__title">{title}{root ? <span className="muted small pr-table__sub">{root}</span> : null}</h3>
      <ListTable id={id} rows={rows} cols={ENTRY_COLS} rowKey={(r) => r.path} initialSort={{ key: "name" }} csvName={id.replace(/\./g, "-")} tools={tools}
        empty={busy ? "Reading…" : "No entries."} />
    </section>
  );
}

const HK_COLS: Col<HousekeepingSampleRow>[] = [
  { key: "folder", label: "Folder", value: (r) => r.folderName },
  { key: "sam", label: "SAM", value: (r) => r.sam ?? null },
  { key: "ad", label: "AD", value: (r) => r.adStatus, render: (r) => <span className="pill">{r.adStatus}</span> },
  { key: "staged", label: "Staged", value: (r) => (r.isStaged ? "Yes" : "No") },
];

export function HousekeepingTable({ id, hk }: { id: string; hk: HousekeepingSummary }) {
  return (
    <section className="pr-table">
      <h3 className="pr-table__title">Profile housekeeping <span className="pill">{hk.status}</span></h3>
      <div className="hk-stats muted small">
        {hk.message ? <>{hk.message} · </> : null}Folders {hk.totalFolders} · Enabled {hk.enabledCount} · Disabled {hk.disabledCount} (30 d {hk.disabledLast30Count}) · Orphans {hk.notFoundCount} · Staged {hk.stagedCount} · Failed {hk.lookupFailedCount}
      </div>
      <ListTable id={id} rows={hk.sampleRows ?? []} cols={HK_COLS} rowKey={(r) => r.path} initialSort={{ key: "folder" }} csvName={id.replace(/\./g, "-")} empty="No sample rows." />
    </section>
  );
}
