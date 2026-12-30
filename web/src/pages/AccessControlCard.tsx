import { useCallback, useEffect, useMemo, useState } from "react";
import { confirmDialog } from "../components/ConfirmHost";
import { ViewTabs } from "../components/Sidebar";
import { appAdmin, appAuth } from "../api/appAuth";
import type { AppRoleRow, AppUserRow, AuditRow, BindOption, DirectoryTest, DomainInput, DomainRow, GroupMapRow, GroupMember, GroupMembers, LockoutRow, OidcConfig, PermissionInfo } from "../api/appAuth";
import { ListTable, type Col } from "../components/ListTable";
import { TestBanner } from "./ComponentDialog";
import { useAppUser, useCan } from "../appAuthContext";
import { zoneLabel } from "../utils/tz";
import { oidcConfigChanged, oidcConfigComplete } from "../utils/oidcConfig";
import { useRuntimeCapability } from "../runtimeContext";

type Tab = "users" | "roles" | "groups" | "oidc" | "lockouts" | "audit" | "me";

/** Settings > Access control: app users, roles, directory group mappings, lockouts, audit. All checks also run on the server. */
export function AccessControlCard({ section }: { section?: string } = {}) {
  const can = useCan();
  const me = useAppUser();
  const tabs = useMemo(() => {
    const t: { id: Tab; label: string }[] = [];
    if (can("users.manage")) t.push({ id: "users", label: "Users" });
    if (can("roles.manage") || can("users.manage")) t.push({ id: "roles", label: "Roles" });
    if (can("users.manage")) t.push({ id: "groups", label: "Domains & groups" }, { id: "oidc", label: "Microsoft Entra ID" }, { id: "lockouts", label: "Lockouts" });
    if (can("audit.read")) t.push({ id: "audit", label: "Audit log" });
    t.push({ id: "me", label: "My password" }); // Domain users see one line here (password managed in AD)
    return t;
  }, [can, me]);
  const [tab, setTab] = useState<Tab | null>(null);
  // The page's second tab row picks the view (#/settings/access/<sub>); the card's own buttons are only a fallback.
  const wanted = (section as Tab | undefined) ?? tab;
  // An unknown or forbidden section renders nothing else.
  const active = wanted && tabs.some((t) => t.id === wanted) ? wanted : section !== undefined ? null : tabs[0]?.id ?? null;
  // Only a local administrator may set passwords or add/enable/disable/delete local users (the server enforces it too: 403 + audit).
  const canCred = !!me?.canManageLocalCredentials;
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  if (!me || tabs.length === 0) return null;

  const run = async (fn: () => Promise<unknown>, ok?: string) => {
    setError(null);
    setMsg(null);
    try {
      await fn();
      if (ok) setMsg(ok);
      return true;
    } catch (e) {
      setError(e instanceof Error ? e.message : "Request failed");
      return false;
    }
  };

  return (
    <div className="card design-b-card ac-card">
      {section === undefined ? (
        <ViewTabs small label="Access" active={active ?? ""} onPick={(id) => setTab(id as Tab)} tabs={tabs.map((t) => ({ id: t.id, label: t.label }))} />
      ) : null}
      {section !== undefined && active === null ? <p className="ac-oneline">You don't have access to this section.</p> : null}
      {error ? <div className="error banner">{error}</div> : null}
      {msg ? <div className="banner banner--info">{msg}</div> : null}
      {active === "users" ? <UsersTab run={run} canRoles={can("roles.manage")} meName={me.username} canCred={canCred} /> : null}
      {active === "roles" ? <RolesTab run={run} canEdit={can("roles.manage")} /> : null}
      {active === "groups" ? <GroupsTab run={run} /> : null}
      {active === "oidc" ? <OidcTab run={run} canEdit={!!me.canManageSso} /> : null}
      {active === "lockouts" ? <LockoutsTab run={run} /> : null}
      {active === "audit" ? <AuditTab run={run} /> : null}
      {active === "me" ? (me.source === "local" ? <MyPasswordTab run={run} />
        : me.source === "oidc" ? <p className="ac-oneline">Your password is managed in Microsoft Entra ID.</p>
        : <p className="ac-oneline">Your password is managed in Active Directory.</p>) : null}
    </div>
  );
}

type Run = (fn: () => Promise<unknown>, ok?: string) => Promise<boolean>;

function UsersTab({ run, meName, canCred }: { run: Run; canRoles: boolean; meName: string; canCred: boolean }) {
  const [users, setUsers] = useState<AppUserRow[]>([]);
  const [roles, setRoles] = useState<AppRoleRow[]>([]);
  const [draft, setDraft] = useState({ username: "", displayName: "", roleId: "viewer", password: "", mustChangePassword: true });
  const [reset, setReset] = useState<{ id: number; password: string } | null>(null);
  const load = useCallback(
    () => run(async () => {
      const [u, r] = await Promise.all([appAdmin.users(), appAdmin.roles()]);
      setUsers(u);
      setRoles(r);
    }),
    [run]
  );
  useEffect(() => {
    void load();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <>
      <table className="data-table">
        <thead>
          <tr>
            <th>User</th>
            <th>Name</th>
            <th>Role</th>
            <th>Status</th>
            <th>Last sign-in</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {users.map((u) => (
            <tr key={u.id}>
              <td>
                {u.username}
                {u.builtIn ? <span className="spill spill-none" style={{ marginLeft: 6 }}><i />Built in</span> : null}
              </td>
              <td>{u.displayName}</td>
              <td>
                {!canCred || u.builtIn || u.username === meName ? (
                  u.roleName
                ) : (
                  <select
                    className="input"
                    value={u.roleId}
                    onChange={(e) => void run(() => appAdmin.updateUser(u.id, { roleId: e.target.value }), `Role changed for ${u.username}.`).then(load)}
                  >
                    {roles.map((r) => (
                      <option key={r.id} value={r.id}>
                        {r.name}
                      </option>
                    ))}
                  </select>
                )}
              </td>
              <td>
                <span className={`spill ${u.lockedUntilCt ? "spill-bad" : u.enabled ? "spill-ok" : "spill-none"}`} title={u.lockedUntilCt ? `Locked until ${u.lockedUntilCt}` : undefined}>{u.lockedUntilCt ? "Locked" : u.enabled ? "Enabled" : u.hasPassword ? "Disabled" : "No password"}</span>
                {u.mustChangePassword ? <span className="muted small"> must change password</span> : null}
              </td>
              <td className="muted">{u.lastSignInCt ?? "never"}</td>
              <td style={{ whiteSpace: "nowrap" }}>
                {!canCred ? (
                  u.lockedUntilCt ? (
                    <button type="button" className="btn btn--ghost" onClick={() => void run(() => appAdmin.unlock(u.lockKey), `${u.username} unlocked.`).then(load)}>
                      Unlock
                    </button>
                  ) : null
                ) : reset?.id === u.id ? (
                  <>
                    <input
                      className="input"
                      type="password"
                      autoComplete="new-password"
                      placeholder="New password"
                      value={reset.password}
                      onChange={(e) => setReset({ id: u.id, password: e.target.value })}
                    />{" "}
                    <button
                      type="button"
                      className="btn btn--primary"
                      onClick={() =>
                        void run(() => appAdmin.resetPassword(u.id, reset.password, u.username !== meName), `Password set for ${u.username}.`).then((ok) => {
                          if (ok) setReset(null);
                          return load();
                        })
                      }
                    >
                      Set
                    </button>{" "}
                    <button type="button" className="btn btn--ghost" onClick={() => setReset(null)}>
                      Cancel
                    </button>
                  </>
                ) : (
                  <>
                    <button type="button" className="btn btn--ghost" onClick={() => setReset({ id: u.id, password: "" })}>
                      Set password
                    </button>
                    {u.username !== "admin" && u.username !== meName && (u.hasPassword || u.enabled) ? (
                      <button
                        type="button"
                        className="btn btn--ghost"
                        onClick={() => void run(() => appAdmin.updateUser(u.id, { enabled: !u.enabled }), `${u.username} ${u.enabled ? "disabled" : "enabled"}.`).then(load)}
                      >
                        {u.enabled ? "Disable" : "Enable"}
                      </button>
                    ) : null}
                    {u.lockedUntilCt ? (
                      <button type="button" className="btn btn--ghost" onClick={() => void run(() => appAdmin.unlock(u.lockKey), `${u.username} unlocked.`).then(load)}>
                        Unlock
                      </button>
                    ) : null}
                    {!u.builtIn && u.username !== meName ? (
                      <button
                        type="button"
                        className="btn btn--ghost"
                        onClick={async () => {
                          if (await confirmDialog(`Delete ${u.username}?`)) void run(() => appAdmin.deleteUser(u.id), `${u.username} deleted.`).then(load);
                        }}
                      >
                        Delete
                      </button>
                    ) : null}
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {canCred && (
      <div className="access-form">
        <label className="muted small">
          User name
          <input className="input" value={draft.username} onChange={(e) => setDraft({ ...draft, username: e.target.value })} spellCheck={false} />
        </label>
        <label className="muted small">
          Display name
          <input className="input" value={draft.displayName} onChange={(e) => setDraft({ ...draft, displayName: e.target.value })} />
        </label>
        <label className="muted small">
          Role
          <select className="input" value={draft.roleId} onChange={(e) => setDraft({ ...draft, roleId: e.target.value })}>
            {roles.map((r) => (
              <option key={r.id} value={r.id}>
                {r.name}
              </option>
            ))}
          </select>
        </label>
        <label className="muted small">
          Temporary password
          <input className="input" type="password" autoComplete="new-password" value={draft.password} onChange={(e) => setDraft({ ...draft, password: e.target.value })} />
        </label>
        <label className="muted small" style={{ flexDirection: "row", alignItems: "center" }}>
          <input type="checkbox" checked={draft.mustChangePassword} onChange={(e) => setDraft({ ...draft, mustChangePassword: e.target.checked })} />
          Must change at first sign-in
        </label>
        <button
          type="button"
          className="btn btn--primary"
          onClick={() =>
            void run(() => appAdmin.createUser(draft), `${draft.username} added.`).then((ok) => {
              if (ok) setDraft({ username: "", displayName: "", roleId: draft.roleId, password: "", mustChangePassword: true });
              return load();
            })
          }
        >
          Add local user
        </button>
      </div>
      )}
    </>
  );
}

function RolesTab({ run, canEdit }: { run: Run; canEdit: boolean }) {
  const [roles, setRoles] = useState<AppRoleRow[]>([]);
  const [perms, setPerms] = useState<PermissionInfo[]>([]);
  const [edit, setEdit] = useState<{ id: string | null; name: string; description: string; permissions: string[] } | null>(null);
  const load = useCallback(
    () => run(async () => {
      const [r, p] = await Promise.all([appAdmin.roles(), appAdmin.permissions()]);
      setRoles(r);
      setPerms(p);
    }),
    [run]
  );
  useEffect(() => {
    void load();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const label = (n: string) => perms.find((p) => p.name === n)?.label ?? n;

  async function save() {
    if (!edit) return;
    const body = { name: edit.name, description: edit.description, permissions: edit.permissions };
    const ok = await run(() => (edit.id ? appAdmin.updateRole(edit.id, body) : appAdmin.createRole(body)), `Role ${edit.name} saved.`);
    if (ok) setEdit(null);
    await load();
  }

  return (
    <>
      <table className="data-table ac-roles">
        <thead>
          <tr>
            <th>Role</th>
            <th>Permissions</th>
            {canEdit && roles.some((x) => !x.builtIn) ? <th /> : null}
          </tr>
        </thead>
        <tbody>
          {roles.map((r) => (
            <tr key={r.id}>
              <td title={r.description || undefined}>
                <strong>{r.name}</strong>
                {r.builtIn ? <span className="spill spill-none" style={{ marginLeft: 6 }}><i />Built in</span> : null}
              </td>
              <td className="small ac-roles__perms" title={r.permissions.map(label).join(", ")}>{r.permissions.length} · {r.permissions.map(label).join(", ")}</td>
              {canEdit && roles.some((x) => !x.builtIn) ? <td style={{ whiteSpace: "nowrap" }}>
                {canEdit && !r.builtIn ? (
                  <>
                    <button type="button" className="btn btn--ghost" onClick={() => setEdit({ id: r.id, name: r.name, description: r.description, permissions: [...r.permissions] })}>
                      Edit
                    </button>
                    <button
                      type="button"
                      className="btn btn--ghost"
                      onClick={async () => {
                        if (await confirmDialog(`Delete role ${r.name}?`)) void run(() => appAdmin.deleteRole(r.id), `Role ${r.name} deleted.`).then(load);
                      }}
                    >
                      Delete
                    </button>
                  </>
                ) : null}
              </td> : null}
            </tr>
          ))}
        </tbody>
      </table>
      {canEdit && !edit ? (
        <div className="panel__actions" style={{ marginTop: 3 }}>
          <button type="button" className="btn btn--primary" onClick={() => setEdit({ id: null, name: "", description: "", permissions: ["helpdesk.read"] })}>
            New role
          </button>
        </div>
      ) : null}
      {canEdit && edit ? (
        <div style={{ marginTop: 6 }}>
          <div className="access-form">
            <label className="muted small">
              Role name
              <input className="input" value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} />
            </label>
            <label className="muted small" style={{ flex: 1 }}>
              Description
              <input className="input" style={{ width: "100%" }} value={edit.description} onChange={(e) => setEdit({ ...edit, description: e.target.value })} />
            </label>
          </div>
          <div className="access-perms">
            {perms.map((p) => (
              <label key={p.name} className="small" title={p.description}>
                <input
                  type="checkbox"
                  checked={edit.permissions.includes(p.name)}
                  onChange={(e) =>
                    setEdit({
                      ...edit,
                      permissions: e.target.checked ? [...edit.permissions, p.name] : edit.permissions.filter((x) => x !== p.name)
                    })
                  }
                />
                <span>
                  {p.label}
                  <span className="muted"> · {p.group}{p.isChange ? " · change" : ""}</span>
                </span>
              </label>
            ))}
          </div>
          <div className="panel__actions">
            <button type="button" className="btn btn--primary" onClick={() => void save()}>
              Save role
            </button>
            <button type="button" className="btn btn--ghost" onClick={() => setEdit(null)}>
              Cancel
            </button>
          </div>
        </div>
      ) : null}
    </>
  );
}

type DomDraft = { id?: number; netbios: string; dnsDomain: string; servers: string; locate: boolean; port: string; baseDn: string; validate: boolean; enabled: boolean;
  bind: string };
const blankDom: DomDraft = { netbios: "", dnsDomain: "", servers: "", locate: true, port: "636", baseDn: "", validate: true, enabled: true, bind: "" };
const toInput = (d: DomDraft): DomainInput => ({
  netbios: d.netbios.trim(), dnsDomain: d.dnsDomain.trim(), servers: d.servers.split(/[\n,]/).map((x) => x.trim()).filter(Boolean),
  locate: d.locate, port: Number(d.port) || 636, baseDn: d.baseDn.trim(), validateServerCertificate: d.validate, enabled: d.enabled, bindRef: d.bind
});

/** Add/Edit an AD domain, in the same dialog shell (mon-dlg) as the monitored-component form. */
function DomainDialog({ draft, setDraft, busy, test, binds, onSave, onClose }: {
  draft: DomDraft; setDraft: (d: DomDraft) => void; busy: string | null; test: { ok: boolean; message: string } | null; binds: BindOption[];
  onSave: (test: boolean) => void; onClose: () => void;
}) {
  const sources = [...new Set(binds.map((b) => b.source))];
  const missing = !!draft.bind && !binds.some((b) => b.ref === draft.bind);
  return (
    <div className="mon-dlg__scrim" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="mon-dlg" role="dialog" aria-modal="true" aria-labelledby="dom-dlg-title">
        <header className="mon-dlg__head">
          <h3 id="dom-dlg-title">{draft.id ? `Edit ${draft.netbios}` : "Add domain"}</h3>
          <button type="button" className="btn btn--ghost btn--sm" aria-label="Close" onClick={onClose}>✕</button>
        </header>
        <div className="mon-form__grid">
          <label>
            <span className="muted small">NetBIOS name</span>
            <input className="input" value={draft.netbios} autoFocus maxLength={15} spellCheck={false} onChange={(e) => setDraft({ ...draft, netbios: e.target.value.toUpperCase() })} placeholder="CORP" />
          </label>
          <label>
            <span className="muted small">DNS domain</span>
            <input className="input" value={draft.dnsDomain} spellCheck={false} onChange={(e) => setDraft({ ...draft, dnsDomain: e.target.value })} placeholder="corp.example.com" />
          </label>
          <label className="mon-form__check mon-dlg__wide">
            <input type="checkbox" checked={draft.locate} onChange={(e) => setDraft({ ...draft, locate: e.target.checked })} /> Find domain controllers with the DC locator (DNS SRV)
          </label>
          <label className="mon-dlg__wide">
            <span className="muted small">Domain controllers{draft.locate ? " (optional)" : ""}</span>
            <textarea className="input" rows={2} value={draft.servers} spellCheck={false} onChange={(e) => setDraft({ ...draft, servers: e.target.value })} placeholder="dc01.corp.example.com" />
          </label>
          <label className="mon-dlg__wide">
            <span className="muted small">Bind account</span>
            <select className={`input${draft.bind && !missing ? "" : " is-required"}`} required value={missing ? "" : draft.bind} aria-required="true"
              onChange={(e) => setDraft({ ...draft, bind: e.target.value })}>
              <option value="" disabled>{binds.length ? "Pick a saved credential" : "No saved credentials"}</option>
              {sources.map((src) => (
                <optgroup key={src} label={src}>
                  {binds.filter((b) => b.source === src).map((b) => <option key={b.ref} value={b.ref} disabled={!b.hasPassword}>{b.label}</option>)}
                </optgroup>
              ))}
            </select>
          </label>
          <label>
            <span className="muted small">LDAPS port</span>
            <input className="input" inputMode="numeric" value={draft.port} onChange={(e) => setDraft({ ...draft, port: e.target.value })} placeholder="636" />
          </label>
          <label>
            <span className="muted small">Base DN (blank = from DNS domain)</span>
            <input className="input" value={draft.baseDn} spellCheck={false} onChange={(e) => setDraft({ ...draft, baseDn: e.target.value })} placeholder="DC=corp,DC=example,DC=com" />
          </label>
          <label className="mon-form__check">
            <input type="checkbox" checked={draft.validate} onChange={(e) => setDraft({ ...draft, validate: e.target.checked })} /> Validate certificate
          </label>
          <label className="mon-form__check">
            <input type="checkbox" checked={draft.enabled} onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })} /> Enabled
          </label>
        </div>
        <TestBanner ok={test?.ok} message={test?.message} />
        <footer className="mon-dlg__foot">
          <button type="button" className="btn btn--ghost" disabled={!!busy || !draft.bind || missing} title="Saves, then tests" onClick={() => onSave(true)}>
            {busy === "test" ? "Testing…" : "Test connection"}
          </button>
          <span className="hd-topbar__spacer" />
          <button type="button" className="btn btn--ghost" disabled={!!busy} onClick={onClose}>Cancel</button>
          <button type="button" className="btn btn--primary" disabled={!!busy || !draft.bind || missing} onClick={() => onSave(false)}>{busy === "save" ? "Saving…" : draft.id ? "Save" : "Add"}</button>
        </footer>
      </div>
    </div>
  );
}

const testLine = (t: DirectoryTest) => {
  if (t.locateError || !t.results.length) return `LDAPS failed · ${t.locateError || "no domain controllers found"}`;
  if (!t.results.some((x) => x.ok)) return `LDAPS failed · ${t.results.map((x) => `${x.server}: ${x.error ?? "no answer"}`).join("; ")}`;
  const who = t.bindAccount ? ` as ${t.bindAccount}` : "";
  return `LDAPS OK · bind${who}: ` + t.results.map((x) => `${x.server} ${x.bind?.ok ? "OK" : x.bind?.error ?? x.error ?? "failed"}`).join("; ");
};

function GroupsTab({ run }: { run: Run }) {
  const [doms, setDoms] = useState<DomainRow[]>([]);
  const [maps, setMaps] = useState<GroupMapRow[]>([]);
  const [roles, setRoles] = useState<AppRoleRow[]>([]);
  const [group, setGroup] = useState("");
  const [domain, setDomain] = useState("");
  const [roleId, setRoleId] = useState("viewer");
  const [tests, setTests] = useState<Record<number, DirectoryTest | "running">>({});
  const [draft, setDraft] = useState<DomDraft | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [dlgTest, setDlgTest] = useState<{ ok: boolean; message: string } | null>(null);
  const [binds, setBinds] = useState<BindOption[]>([]);
  const [mem, setMem] = useState<Record<number, GroupMembers | "loading">>({});
  const [cnt, setCnt] = useState<Record<number, GroupMembers | "loading">>({});
  const [pick, setPick] = useState<number | null>(null);
  const fail = (e: Error) => ({ group: "", domain: "", ok: false, error: e.message, members: [] } as GroupMembers);
  const readMembers = useCallback(async (id: number, fresh = false) => {
    setMem((x) => ({ ...x, [id]: "loading" }));
    const r = await appAdmin.groupMembers(id, fresh).catch(fail);
    setMem((x) => ({ ...x, [id]: r }));
    setCnt((x) => ({ ...x, [id]: { ...r, count: r.ok ? r.members.length : null } }));
  }, []);
  useEffect(() => {
    let live = true;
    void (async () => {
      for (const m of maps) {
        if (!live) return;
        setCnt((x) => ({ ...x, [m.id]: x[m.id] ?? "loading" }));
        const r = await appAdmin.groupMemberCount(m.id).catch(fail);
        if (live) setCnt((x) => ({ ...x, [m.id]: r }));
      }
    })();
    return () => { live = false; };
  }, [maps]);
  const openMembers = (id: number) => {
    if (pick === id) { setPick(null); return; }
    setPick(id);
    void readMembers(id);
  };
  const load = useCallback(
    () => run(async () => {
      const [g, r, b] = await Promise.all([appAdmin.groups(), appAdmin.roles(), appAdmin.bindAccounts().catch(() => [] as BindOption[])]);
      setBinds(b);
      setDoms(g.domains ?? []);
      setMaps(g.mappings);
      setRoles(r);
      setDomain((d) => d || (g.domains ?? []).find((x) => x.isDefault)?.netbios || "");
    }),
    [run]
  );
  useEffect(() => {
    void load();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const runTest = (id: number) => {
    setTests((t) => ({ ...t, [id]: "running" }));
    void run(async () => {
      const r = await appAdmin.testDomain(id);
      setTests((t) => ({ ...t, [id]: r }));
    }).then((ok) => { if (!ok) setTests((t) => { const n = { ...t }; delete n[id]; return n; }); });
  };
  const save = async (test: boolean) => {
    if (!draft) return;
    setBusy(test ? "test" : "save");
    setDlgTest(null);
    const ok = await run(async () => {
      const row = draft.id ? await appAdmin.updateDomain(draft.id, toInput(draft)) : await appAdmin.addDomain(toInput(draft));
      if (test) {
        setDraft({ ...draft, id: row.id });
        const t = await appAdmin.testDomain(row.id);
        setDlgTest({ ok: t.ok, message: testLine(t) });
      }
    }, test ? undefined : `${draft.netbios} saved.`);
    setBusy(null);
    if (ok && !test) setDraft(null);
    void load();
  };
  const edit = (d: DomainRow) => {
    setDlgTest(null);
    setDraft({ id: d.id, netbios: d.netbios, dnsDomain: d.dnsDomain, servers: d.configuredServers.join("\n"), locate: d.locate, port: String(d.port),
      baseDn: d.baseDn, validate: d.validateServerCertificate, enabled: d.enabled, bind: d.bindRef || "" });
  };

  return (
    <>
      <div className="dom-head">
        <h3 className="dom-head__t">AD domains</h3>
        <button type="button" className="btn btn--primary btn--sm" onClick={() => { setDlgTest(null); setDraft({ ...blankDom }); }}>Add domain</button>
      </div>
      <div className="dom-cards">
        {doms.length === 0 ? <p className="ac-oneline">No AD domains</p> : null}
        {doms.map((d) => {
          const t = tests[d.id];
          return (
            <div key={d.id} className={`dom-card${d.enabled ? "" : " is-off"}`}>
              <div className="dom-card__top">
                <b className="dom-card__nb">{d.netbios}</b>
                {d.isDefault ? <span className="spill spill-ok" title="Bare user names sign in here">Default</span> : null}
                {d.enabled && d.bindRequired ? <span className="spill spill-warn">Bind account required</span>
                  : <span className={`spill ${d.ready ? "spill-ok" : d.enabled ? "spill-warn" : "spill-none"}`}>{d.ready ? "Enabled" : d.enabled ? "Incomplete" : "Disabled"}</span>}
                <span className="hd-topbar__spacer" />
                <button type="button" className="btn btn--ghost btn--xs" disabled={t === "running"} onClick={() => runTest(d.id)}>{t === "running" ? "Testing…" : "Test connection"}</button>
                <button type="button" className="btn btn--ghost btn--xs" onClick={() => edit(d)}>Edit</button>
                {!d.isDefault ? <button type="button" className="btn btn--ghost btn--xs" onClick={() => void run(() => appAdmin.defaultDomain(d.id), `${d.netbios} is now the default.`).then(load)}>Make default</button> : null}
                <button type="button" className="btn btn--ghost btn--xs" onClick={async () => { if (await confirmDialog(`Remove ${d.netbios}?`)) void run(() => appAdmin.deleteDomain(d.id), `${d.netbios} removed.`).then(load); }}>Remove</button>
              </div>
              <dl className="dom-card__kv">
                <dt>DNS domain</dt><dd>{d.dnsDomain || "—"}</dd>
                <dt>DCs</dt>
                <dd>{d.serverSource === "locator" ? "DC locator" : d.serverSource === "config" ? "Fixed list" : "None"}{d.site ? ` · site ${d.site}` : ""} · <code>{d.locatorDc || d.servers[0] || "none found"}</code>{d.servers.length > 1 ? ` +${d.servers.length - 1}` : ""}</dd>
                <dt>LDAPS</dt><dd>{d.port} · certificate {d.validateServerCertificate ? "validated" : <span className="error">not checked</span>}</dd>
                <dt>Base DN</dt><dd><code>{d.effectiveBaseDn || "—"}</code></dd>
                <dt>Bind account</dt><dd>{d.bindAccount ?? <span className="error">{d.bindState || "Bind account required"}</span>}</dd>
              </dl>
              {t && t !== "running" ? <div className={`dom-card__test ${t.ok ? "is-ok" : "is-bad"}`} role="status">{t.ok ? "✓" : "✕"} {testLine(t)}</div> : null}
            </div>
          );
        })}
      </div>
      <h3 className="dom-head__t" style={{ marginTop: 14 }}>Group mappings</h3>
      <table className="data-table">
        <thead>
          <tr>
            <th>Domain</th>
            <th>AD group</th>
            <th>Role</th>
            <th className="num">Members</th>
            <th>Added</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {maps.length === 0 ? (
            <tr>
              <td colSpan={6}>No groups mapped</td>
            </tr>
          ) : (
            maps.map((m) => {
              const g = cnt[m.id];
              const n = g === "loading" || !g ? (m.members ?? null) : g.ok ? (g.count ?? null) : null;
              return (
              <tr key={m.id} className={pick === m.id ? "is-picked" : undefined}>
                <td>{m.domain}</td>
                <td>{m.group}</td>
                <td>{m.roleName}</td>
                <td className="num">
                  <button type="button" className="gm-count" aria-pressed={pick === m.id} title={g && g !== "loading" && !g.ok ? g.error : undefined}
                    onClick={() => openMembers(m.id)}>
                    {n != null ? `${n.toLocaleString()}${g && g !== "loading" && g.truncated ? "+" : ""}` : g === "loading" || !g ? "…" : "Unreadable"}
                  </button>
                </td>
                <td className="muted">{m.createdCt} by {m.createdBy}</td>
                <td>
                  <button type="button" className="btn btn--ghost" onClick={() => void run(() => appAdmin.deleteGroup(m.id), `Mapping for ${m.domain}\\${m.group} removed.`).then(load)}>Remove</button>
                </td>
              </tr>
              );
            })
          )}
        </tbody>
      </table>
      {pick != null && maps.some((m) => m.id === pick) ? <MembersPanel m={maps.find((x) => x.id === pick)!} data={mem[pick]} onRefresh={() => void readMembers(pick, true)} onClose={() => setPick(null)} /> : null}
      <div className="access-form">
        <label className="muted small">
          Domain
          <select className="input" value={domain} onChange={(e) => setDomain(e.target.value)}>
            {doms.map((d) => <option key={d.id} value={d.netbios}>{d.netbios}{d.isDefault ? " (default)" : ""}</option>)}
          </select>
        </label>
        <label className="muted small">
          AD group (name or DN)
          <input className="input" value={group} onChange={(e) => setGroup(e.target.value)} placeholder="HD-Tier1" spellCheck={false} />
        </label>
        <label className="muted small">
          Role
          <select className="input" value={roleId} onChange={(e) => setRoleId(e.target.value)}>
            {roles.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
          </select>
        </label>
        <button type="button" className="btn btn--primary" disabled={!doms.length}
          onClick={() => void run(() => appAdmin.addGroup(group, roleId, domain), `${domain}\\${group} mapped.`).then((ok) => { if (ok) setGroup(""); return load(); })}>
          Map group
        </button>
      </div>
      {draft ? <DomainDialog draft={draft} setDraft={setDraft} busy={busy} test={dlgTest} binds={binds} onSave={(t) => void save(t)} onClose={() => setDraft(null)} /> : null}
    </>
  );
}

const memberCols: Col<GroupMember>[] = [
  { key: "user", label: "User", value: (r) => r.user },
  { key: "name", label: "Display name", value: (r) => r.displayName },
  { key: "upn", label: "UPN", value: (r) => r.upn, secondary: true },
  { key: "via", label: "Membership", value: (r) => (r.direct ? "Direct" : "Nested") },
  { key: "ad", label: "AD account", value: (r) => (r.disabled ? "Disabled" : "Enabled") },
  { key: "last", label: "Last Hub sign-in", value: (r) => r.lastSignInCt ?? "Never", sort: (r) => r.lastSignInUtc ?? "" },
];

/** Users of one mapped AD group (nested included), from AD. */
function MembersPanel({ m, data, onRefresh, onClose }: { m: GroupMapRow; data: GroupMembers | "loading" | undefined; onRefresh: () => void; onClose: () => void }) {
  const d = data && data !== "loading" ? data : null;
  const rows = d?.members ?? [];
  const off = rows.filter((r) => r.disabled).length;
  const signed = rows.filter((r) => r.lastSignInUtc).length;
  return (
    <section className="gm-panel">
      <div className="gm-panel__head">
        <h3 className="dom-head__t">Members · {m.domain ? `${m.domain}\\` : ""}{m.group}</h3>
        {d?.ok ? <span className="muted small">{rows.length.toLocaleString()}{d.truncated ? "+" : ""} users · {off} disabled · {signed} signed in to Hub · read {d.readCt}</span> : null}
        <span className="hd-topbar__spacer" />
        <button type="button" className="btn btn--ghost btn--xs" disabled={data === "loading"} onClick={onRefresh}>{data === "loading" ? "Reading…" : "Refresh"}</button>
        <button type="button" className="btn btn--ghost btn--xs" onClick={onClose}>Close</button>
      </div>
      {data === "loading" && !d ? <p className="muted small">Reading AD…</p>
        : d && !d.ok ? <p className="error small">{d.error}</p>
        : <ListTable id="ac.groupmembers" rows={rows} cols={memberCols} rowKey={(r) => r.user} initialSort={{ key: "user" }}
            rowClass={(r) => (r.disabled ? "gm-off" : undefined)} csvName={`members-${m.domain}-${m.group}`.replace(/[^\w-]+/g, "-")} empty="No users in this group" />}
    </section>
  );
}

const emptyOidc: OidcConfig = {
  enabled: false, tenantId: "", clientId: "", publicBaseUrl: "", certThumbprint: "",
  callbackUrl: "", ready: false, updatedUtc: 0, updatedBy: "", mappings: [],
};

function OidcTab({ run, canEdit }: { run: Run; canEdit: boolean }) {
  const [cfg, setCfg] = useState<OidcConfig>(emptyOidc);
  const [saved, setSaved] = useState<OidcConfig | null>(null);
  const [roles, setRoles] = useState<AppRoleRow[]>([]);
  const [entraRole, setEntraRole] = useState("");
  const [roleId, setRoleId] = useState("viewer");
  const [tested, setTested] = useState<string | null>(null);
  const signIn = useRuntimeCapability("oidc.signIn");
  const load = useCallback(() => run(async () => {
    const [o, r] = await Promise.all([appAdmin.oidc(), appAdmin.roles()]);
    setCfg(o); setSaved(o); setRoles(r); setTested(null);
  }), [run]);
  useEffect(() => { void load(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const applicationUrl = window.location.origin;
  const callback = applicationUrl + "/api/app/auth/oidc/callback";
  const nextConfig = { ...cfg, publicBaseUrl: applicationUrl };
  const dirty = canEdit && oidcConfigChanged(saved, cfg, applicationUrl);
  const savedComplete = oidcConfigComplete(saved);
  const draftComplete = oidcConfigComplete(nextConfig);
  const canEnable = draftComplete && cfg.mappings.length > 0;
  const canSave = dirty && (!cfg.enabled || canEnable);
  const change = (patch: Partial<OidcConfig>) => {
    setCfg((current) => ({ ...current, ...patch }));
    setTested(null);
  };
  const save = () => void run(async () => {
    const next = await appAdmin.saveOidc(nextConfig);
    setCfg(next); setSaved(next); setTested(null);
  }, "Microsoft Entra ID settings saved.");
  const test = () => void run(async () => {
    const r = await appAdmin.testOidc();
    setTested(`Connected · ${r.issuer} · certificate ${r.certificateSha256.slice(0, 12)}`);
  });
  return (
    <>
      <div className="oidc-grid">
        <label><span className="muted small">Directory (tenant) ID</span><input className="input" value={cfg.tenantId} disabled={!canEdit} spellCheck={false}
          onChange={(e) => change({ tenantId: e.target.value })} /></label>
        <label><span className="muted small">Application (client) ID</span><input className="input" value={cfg.clientId} disabled={!canEdit} spellCheck={false}
          onChange={(e) => change({ clientId: e.target.value })} /></label>
        <label><span className="muted small">Certificate thumbprint</span><input className="input mono" value={cfg.certThumbprint} disabled={!canEdit}
          maxLength={59} spellCheck={false} onChange={(e) => change({ certThumbprint: e.target.value.toUpperCase() })} /></label>
        <label className="oidc-callback"><span className="muted small">Web redirect URI</span><input className="input mono" value={callback} readOnly /></label>
        <label className="mon-form__check"><input type="checkbox" checked={cfg.enabled} disabled={!canEdit || (!cfg.enabled && !canEnable)}
          onChange={(e) => change({ enabled: e.target.checked })} /> Enable Microsoft Entra ID sign-in</label>
      </div>
      <div className="panel__actions">
        {canEdit ? <button type="button" className="btn btn--primary" disabled={!canSave} onClick={save}>Save changes</button> : null}
        {canEdit ? <button type="button" className="btn btn--ghost" disabled={dirty || !savedComplete} onClick={test}>Test connection</button> : null}
        <a className="btn btn--ghost" href="#/about?tab=guide&runbook=entra">Configuration guide</a>
        <span className={`spill ${dirty ? "spill-warn" : saved?.ready ? "spill-ok" : "spill-none"}`}><i />{dirty ? "Unsaved changes" : saved?.ready ? "Active" : saved?.enabled ? "Action required" : "Disabled"}</span>
        {tested ? <span className="small">{tested}</span> : null}
        {!signIn.available ? <span className="spill spill-warn"><i />{signIn.reason}</span> : null}
      </div>
      <h3 className="dom-head__t" style={{ marginTop: 14 }}>Role mappings</h3>
      <table className="data-table">
        <thead><tr><th>App role value</th><th>Nova Hub role</th><th>Added</th>{canEdit ? <th /> : null}</tr></thead>
        <tbody>
          {cfg.mappings.length ? cfg.mappings.map((m) => <tr key={m.id}>
            <td><code>{m.entraRole}</code></td><td>{m.roleName}</td><td className="muted">{m.createdCt} by {m.createdBy}</td>
            {canEdit ? <td><button type="button" className="btn btn--ghost" disabled={dirty} onClick={async () => {
              if (await confirmDialog(`Remove Entra app-role mapping ${m.entraRole}?`)) {
                void run(() => appAdmin.deleteOidcRole(m.id), `${m.entraRole} mapping removed.`).then(load);
              }
            }}>Remove</button></td> : null}
          </tr>) : <tr><td colSpan={canEdit ? 4 : 3}>No app roles mapped</td></tr>}
        </tbody>
      </table>
      {canEdit ? <div className="access-form">
        <label className="muted small">App role value<input className="input" value={entraRole} spellCheck={false}
          placeholder="NovaHub.Viewer" onChange={(e) => setEntraRole(e.target.value)} /></label>
        <label className="muted small">Nova Hub role<select className="input" value={roleId} onChange={(e) => setRoleId(e.target.value)}>
          {roles.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
        </select></label>
        <button type="button" className="btn btn--primary" disabled={dirty || !entraRole.trim()} onClick={() =>
          void run(() => appAdmin.addOidcRole(entraRole.trim(), roleId), `${entraRole.trim()} mapped.`).then((ok) => {
            if (ok) setEntraRole(""); return load();
          })}>Map app role</button>
      </div> : null}
    </>
  );
}

function LockoutsTab({ run }: { run: Run }) {
  const [rows, setRows] = useState<LockoutRow[]>([]);
  const load = useCallback(() => run(async () => setRows(await appAdmin.lockouts())), [run]);
  useEffect(() => {
    void load();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <table className="data-table">
      <thead>
        <tr>
          <th>Account</th>
          <th>Locked until</th>
          <th>Last failure</th>
          <th />
        </tr>
      </thead>
      <tbody>
        {rows.length === 0 ? (
          <tr>
            <td colSpan={4}>No locked accounts.</td>
          </tr>
        ) : (
          rows.map((l) => (
            <tr key={l.principal}>
              <td>{l.principal}</td>
              <td>{l.lockedUntilCt}</td>
              <td className="muted">{l.lastFailedCt}</td>
              <td>
                <button type="button" className="btn btn--ghost" onClick={() => void run(() => appAdmin.unlock(l.principal), `${l.principal} unlocked.`).then(load)}>
                  Unlock
                </button>
              </td>
            </tr>
          ))
        )}
      </tbody>
    </table>
  );
}

const LS_AUDIT_ADV = "hd.web.auditAdvanced";
const AUDIT_PAGE = 200;

function AuditTab({ run }: { run: Run }) {
  const [rows, setRows] = useState<AuditRow[]>([]);
  const [q, setQ] = useState("");
  const [actor, setActor] = useState("");
  const [action, setAction] = useState("");
  const [dq, setDq] = useState("");
  const [dActor, setDActor] = useState("");
  const [dAction, setDAction] = useState("");
  const [advanced, setAdvanced] = useState(() => {
    try {
      return localStorage.getItem(LS_AUDIT_ADV) === "1";
    } catch {
      return false;
    }
  });
  const [more, setMore] = useState(false);

  const fetchPage = useCallback(
    async (before?: number) =>
      appAdmin.audit({
        limit: AUDIT_PAGE,
        before,
        q: dq || undefined,
        actor: dActor || undefined,
        action: dAction || undefined,
        advanced,
      }),
    [dq, dActor, dAction, advanced],
  );

  const reload = useCallback(() => {
    void run(async () => {
      const next = await fetchPage();
      setRows(next);
      setMore(next.length >= AUDIT_PAGE);
    });
  }, [run, fetchPage]);

  useEffect(() => {
    reload();
  }, [reload]);

  useEffect(() => {
    const t = window.setTimeout(() => {
      setDq(q.trim());
      setDActor(actor.trim());
      setDAction(action.trim());
    }, 300);
    return () => window.clearTimeout(t);
  }, [q, actor, action]);

  const onAdvanced = (on: boolean) => {
    setAdvanced(on);
    try {
      localStorage.setItem(LS_AUDIT_ADV, on ? "1" : "0");
    } catch {
      /* ignore */
    }
  };

  const loadMore = () => {
    const last = rows[rows.length - 1]?.id;
    if (last == null) return;
    void run(async () => {
      const next = await fetchPage(last);
      setRows((prev) => [...prev, ...next]);
      setMore(next.length >= AUDIT_PAGE);
    });
  };

  return (
    <>
      <div className="panel__actions au-bar">
        <input className="au-bar__q" type="search" placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search" />
        <input className="au-bar__f" type="text" placeholder="Action" value={action} onChange={(e) => setAction(e.target.value)} aria-label="Action" title="Exact, or prefix with trailing ." />
        <input className="au-bar__f" type="text" placeholder="By" value={actor} onChange={(e) => setActor(e.target.value)} aria-label="By" />
        <label className="au-bar__adv">
          <input type="checkbox" checked={advanced} onChange={(e) => onAdvanced(e.target.checked)} />
          Advanced
        </label>
        <button type="button" className="btn btn--ghost" onClick={reload}>
          Refresh
        </button>
        {more ? (
          <button type="button" className="btn btn--ghost" onClick={loadMore}>
            More
          </button>
        ) : null}
        <span className="muted small au-bar__count">
          {rows.length} · {zoneLabel()}
        </span>
      </div>
      <table className="data-table au-t">
        <thead>
          <tr>
            <th>When</th>
            <th>By</th>
            <th>Action</th>
            <th>Target</th>
            <th>Detail</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((a) => (
            <tr key={a.id}>
              <td style={{ whiteSpace: "nowrap" }}>{a.atCt}</td>
              <td title={a.actor}>{a.actor}</td>
              <td title={a.action}>{a.action}</td>
              <td title={a.target}>{a.target}</td>
              <td className="small" title={a.detail ?? undefined}>
                {a.detail}
              </td>
            </tr>
          ))}
          {rows.length === 0 ? (
            <tr>
              <td colSpan={5} className="muted small">
                No entries
              </td>
            </tr>
          ) : null}
        </tbody>
      </table>
    </>
  );
}

function MyPasswordTab({ run }: { run: Run }) {
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  return (
    <div className="access-form">
      <label className="muted small">
        Current password
        <input className="input" type="password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} />
      </label>
      <label className="muted small">
        New password
        <input className="input" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} />
      </label>
      <label className="muted small">
        Confirm
        <input className="input" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
      </label>
      <button
        type="button"
        className="btn btn--primary"
        onClick={() =>
          void run(async () => {
            if (next !== confirm) throw new Error("The two passwords don't match.");
            await appAuth.changePassword(cur, next);
            setCur("");
            setNext("");
            setConfirm("");
          }, "Password changed. Your other sessions were signed out.")
        }
      >
        Change password
      </button>
    </div>
  );
}
