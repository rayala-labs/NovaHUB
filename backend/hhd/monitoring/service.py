"""Settings > Monitored components: list, add/edit/delete, test, credential sets, CSV export/import. Passwords never leave the server."""
from __future__ import annotations

from .. import tlstrust
from .store import CS, NUTANIX, POD_OPTIONAL, UAG, kind_label, normalize_kind, parse_url, pod_key


def cert_state(c):
    """'changed' / 'untrusted' from the last Test or poll note; 'pinned' when a trusted certificate is saved."""
    note = c.get("lastTestNote") or ""
    if c.get("lastTestOk") is False and note.startswith(tlstrust.CHANGED_PREFIX):
        return "changed"
    if c.get("lastTestOk") is False and note.startswith(tlstrust.UNTRUSTED_PREFIX):
        return "untrusted"
    return "pinned" if c.get("pin") else None


def cert_message(msg, pinned):
    """A TLS verification failure reads 'Certificate not trusted' (or 'Certificate changed' for a pinned host)."""
    m = msg or ""
    if tlstrust.CHANGED_PREFIX in m:
        return tlstrust.CHANGED_PREFIX + ": " + m.split(tlstrust.CHANGED_PREFIX + ":", 1)[-1].strip()
    if "CERTIFICATE_VERIFY_FAILED" in m or "certificate verify failed" in m.lower():
        why = m.split("certificate verify failed:", 1)[-1].split("(_ssl")[0].strip(" ()") if "certificate verify failed:" in m else "verification failed"
        return f"{tlstrust.CHANGED_PREFIX if pinned else tlstrust.UNTRUSTED_PREFIX}: {why.rstrip('.')}."
    return m


def one_edit(a, b):
    """True when two names differ by exactly one inserted, deleted or changed character."""
    a, b = (a or "").lower(), (b or "").lower()
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b)) == 1
    if len(a) > len(b):
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1:]


_ADDR = {}


def resolved(host, ttl=600):
    """The host's addresses (cached, at most ~1 s per lookup; empty when it doesn't resolve)."""
    import concurrent.futures as cf
    import socket
    import time
    h = (host or "").lower()
    hit = _ADDR.get(h)
    if hit and hit[1] > time.monotonic():
        return hit[0]
    ex = cf.ThreadPoolExecutor(max_workers=1)
    try:
        f = ex.submit(socket.getaddrinfo, h, None)
        out = frozenset(a[4][0] for a in f.result(timeout=1.0))
    except Exception:  # noqa: BLE001
        out = frozenset()
    finally:
        ex.shutdown(wait=False)
    _ADDR[h] = (out, time.monotonic() + ttl)
    return out


def _norm_host(h):
    return (h or "").strip().rstrip(".").lower()


def duplicates(rows, identity=None):
    """{id: (other name, why, other id)} only when two rows of the same kind are the SAME server: same FQDN or short host name
    (case-insensitive), a shared resolved address, the same Connection Server id (from the pod's monitor connection-servers
    list), or failing that the same local pod id together with the same CS name. Rows that merely share a federation, a pod
    list or a certificate (CPA pods often use one certificate) are different servers and never flagged. Only flagged, never removed.
    identity: optional callable(host) -> (cs_id, pod_id) or None, learnt from polling."""
    out = {}
    def ident(r):
        if identity is None:
            return None, r.get("podFoundId")
        try:
            v = identity(r["host"]) or (None, None)
        except Exception:  # noqa: BLE001
            v = (None, None)
        return v[0], v[1] or r.get("podFoundId")
    info = [(r, _norm_host(r["host"]), _norm_host(r["host"]).split(".")[0], ident(r)) for r in rows]
    for i, (a, fa, sa, (ca, pa)) in enumerate(info):
        for b, fb, sb, (cb, pb) in info[i + 1:]:
            if a["kind"] != b["kind"]:
                continue
            why = None
            if fa and fa == fb:
                why = f"same host {b['host']}"
            elif sa and sa == sb and not (_is_ip(fa) or _is_ip(fb)):
                why = f"same host name {sb}"
            elif ca and cb and str(ca).lower() == str(cb).lower():
                why = "same Connection Server id"
            else:
                ra, rb = resolved(a["host"]), resolved(b["host"])
                both = sorted(ra & rb) if ra and rb else []
                if both:
                    why = f"same address {both[0]}"
                elif pa and pb and str(pa) == str(pb) and (a.get("name") or "").strip().lower() == (b.get("name") or "").strip().lower():
                    why = "same pod and Connection Server name"
            if why:
                out.setdefault(a["id"], (b["name"], why, b["id"]))
                out.setdefault(b["id"], (a["name"], why, a["id"]))
    return out


def federation_view(pods, rows):
    """Each stored federation pod with monitored = it has an onboarded Connection Server (by pod id, pod name, or one of its
    CS names / addresses), plus per-Env totals 'N pods (M monitored)'."""
    cs = [r for r in rows if r["kind"] == CS]
    out, envs = [], {}
    for p in pods:
        names = {_norm_host(x["name"]).split(".")[0] for x in p.get("connectionServers") or []}
        names |= {_norm_host(x.get("address") or "").replace("https://", "").split(":")[0].split("/")[0].split(".")[0]
                  for x in p.get("connectionServers") or [] if x.get("address")}
        names.discard("")
        mon = [r for r in cs if (r.get("podFoundId") and str(r["podFoundId"]).lower() == p["id"].lower())
               or (r.get("pod") or r.get("podFound") or "").lower() == p["name"].lower() or _norm_host(r["host"]).split(".")[0] in names]
        v = dict(p, monitored=bool(mon), monitoredBy=[r["name"] for r in mon])
        out.append(v)
        e = envs.setdefault(p.get("env") or "", {"pods": 0, "monitored": 0})
        e["pods"] += 1
        e["monitored"] += 1 if mon else 0
    return {"pods": out, "envs": envs}


def _is_ip(h):
    import ipaddress
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _status_for(err, other=400):
    return 404 if err and "no longer exists" in err else other


class MonitoredComponentService:
    def __init__(self, store, protector, probe, audit, options, status, clock):
        self.store, self.protector, self.probe, self.audit, self.o, self.status, self.clock = store, protector, probe, audit, options, status, clock

    def view(self, c):
        sid = c.get("credentialSetId")
        s = self.store.get_set(sid) if sid is not None else None
        return {"id": c["id"], "kind": c["kind"], "kindLabel": kind_label(c["kind"]), "name": c["name"], "url": c["url"], "host": c["host"],
                "port": c["port"], "pod": c["pod"], "env": c["env"], "username": c["username"], "hasPassword": c["hasPassword"], "enabled": c["enabled"],
                "updatedCt": self.clock.format_ms(c["updatedUtc"]), "updatedBy": c["updatedBy"],
                "lastTestCt": self.clock.format_ms(c["lastTestUtc"]), "lastTestOk": c["lastTestOk"], "lastTestNote": c["lastTestNote"],
                "credentialSetId": sid, "credentialSetName": s["name"] if s else None, "caBundle": c.get("caBundle"),
                "lastPolledCt": self._polled(c), "podKnown": self.pod_known(c.get("pod")),
                "podFound": c.get("podFound"), "envSource": c.get("envSource") or "auto", **self._poll_view(c),
                "pinned": ({"sha256": c["pin"]["sha256"], "by": c["pin"]["by"], "atCt": self.clock.format_ms(c["pin"]["atUtc"]), "subject": c["pin"]["subject"]}
                           if c.get("pin") else None),
                "certState": cert_state(c)}

    poll_state = None  # set by AppContext -> callable(host) returning {"state", "at", "reason", "active"} of the last alarm poll

    def _poll_view(self, c):
        if c["kind"] != CS or not self.poll_state:
            return {}
        try:
            st = self.poll_state(c["host"]) or {}
        except Exception:  # noqa: BLE001
            st = {}
        if not st:
            return {"pollState": None}
        return {"pollState": st.get("state"), "pollCt": self.clock.format(st.get("at")) if st.get("at") else None,
                "pollNote": st.get("reason"), "pollActive": st.get("active")}

    def _views(self):
        rows = self.store.list()
        dup = duplicates(rows, self.cs_identity)
        return [dict(self.view(c), **({"duplicateOf": dup[c["id"]][2], "duplicateOfName": dup[c["id"]][0], "duplicateWhy": dup[c["id"]][1]}
                                      if c["id"] in dup else {})) for c in rows]

    cs_identity = None  # set by AppContext -> callable(host) returning (Connection Server id, pod id) seen by polling

    known_pods = None  # set by AppContext -> callable() returning [{"name", "restricted"}] of onboarded pods

    def federation(self):
        """The federation pods stored from polling, each marked monitored or not."""
        return federation_view(self.store.federation_pods(), self.store.list())

    def pods(self):
        try:
            return list(self.known_pods()) if self.known_pods else []
        except Exception:  # noqa: BLE001
            return []

    def pod_known(self, pod):
        return None if not pod else any(p["name"] == pod for p in self.pods())

    def _check_pod(self, inp, kind, existing):
        """Pod must be an onboarded pod (server-side); Env follows the pod. Blank is allowed only for a Connection Server
        (its pod is discovered from it). An unchanged unknown value is kept so Enable/Disable still works; the row shows it as unknown.
        Until a pod is onboarded (no Connection Server polled yet) there is nothing to check against, so the value is kept as typed."""
        if kind in POD_OPTIONAL and inp.get("env") not in (None, ""):
            inp["envSource"] = "user"  # the Environment of a Connection Server or Prism Central is picked on its form
        if not self.pods():
            return inp, None
        raw = inp.get("pod")
        pod = (raw if raw is not None else (existing or {}).get("pod")) or ""
        pod = str(pod).strip()
        if not pod:
            if kind not in POD_OPTIONAL:
                return None, "Pick the pod this component belongs to."
            inp["pod"] = None
            return inp, None
        hit = next((p for p in self.pods() if p["name"] == pod), None) or next((p for p in self.pods() if pod_key(p["name"]) == pod_key(pod)), None)
        if hit is None:
            if existing is not None and pod == existing.get("pod"):
                return inp, None
            names = ", ".join(p["name"] for p in self.pods())
            return None, f"{pod} isn't an onboarded pod. Pick one of: {names}."
        inp["pod"] = hit["name"]
        if kind not in POD_OPTIONAL or inp.get("envSource") != "user":  # other components inherit the pod's (= its Connection Server's) Env
            inp["env"] = hit.get("env") or ""
            inp["envSource"] = "auto"
        return inp, None

    def _cs_env_to_pod(self, c):
        """A Connection Server's picked Env becomes its pod's Env; the pod's other components follow."""
        pod = c.get("podFound") or (c.get("pod") if self.pod_known(c.get("pod")) else None)  # only a pod Horizon reported
        if c["kind"] == CS and pod and c.get("envSource") == "user":
            try:
                self.store.set_pod_env(pod, c["env"])
            except Exception:  # noqa: BLE001
                pass

    def backfill(self, host, pod_id, pod_name):
        """Store the pod polling found on a Connection Server row whose Pod is 'From this Connection Server'."""
        from .directory import same_host
        for m in self.store.list():
            if m["kind"] != CS or m.get("pod") or not same_host(m["host"], host):
                continue
            known = next((p for p in self.pods() if (p["name"] or "").lower() == (pod_name or "").lower()), None)
            env = (known or {}).get("env")
            if self.store.backfill_pod(m["id"], pod_name, pod_id, env):
                self.audit("system", "component.pod.found", self._target(m), f"pod={pod_name}; env={env or m['env']}")
                self._cs_env_to_pod(self.store.get(m["id"]) or m)

    # ---- environments
    def environments(self):
        return self.store.list_envs()

    def save_environment(self, old, name, actor):
        n, e = self.store.rename_env(old, name, actor) if old else self.store.add_env(name, actor)
        if e:
            return None, e
        self.audit(actor, "environment.rename" if old else "environment.create", f"Environment {n}", f"from={old}" if old else "")
        return n, None

    def delete_environment(self, name, actor):
        n, e = self.store.delete_env(name)
        if e:
            return None, e
        self.audit(actor, "environment.delete", f"Environment {n}", "")
        return n, None

    def set_pod_env(self, pod, env, actor):
        from .store import normalize_env
        hit = next((p for p in self.pods() if (p["name"] or "").lower() == str(pod or "").lower()), None)
        if hit is None:
            return None, f"{pod} isn't an onboarded pod."
        e = normalize_env(env, self.store.known_env_names(), allow_new=True)
        if e is None:
            return None, "Pick or enter an environment name."
        self.store.ensure_env(e, actor)
        self.store.set_pod_env(hit["name"], e)
        self.audit(actor, "pod.env", f"Pod {hit['name']}", f"env={e}")
        return {"name": hit["name"], "env": e}, None

    polled_at = None  # set by AppContext -> callable(host) returning the last poll time (UTC datetime) of that broker

    def _polled(self, c):
        try:
            t = self.polled_at(c["host"]) if self.polled_at else None
            return self.clock.format(t) if t else None
        except Exception:  # noqa: BLE001
            return None

    set_users = None  # set by AppContext -> callable(set_id) returning other users of a set (e.g. ["Monitoring"])

    def _set_uses(self, sid):
        try:
            return list(self.set_users(sid)) if self.set_users else []
        except Exception:  # noqa: BLE001
            return []

    def view_set(self, s):
        uses = self._set_uses(s["id"])
        return {"id": s["id"], "name": s["name"], "kind": s.get("kind", "account"), "username": s["username"], "hasPassword": s["hasPassword"],
                "updatedCt": self.clock.format_ms(s["updatedUtc"]), "updatedBy": s["updatedBy"], "usedBy": s["usedBy"] + len(uses),
                "usedByComponents": s["usedBy"], "usedFor": uses}

    def list(self, can_edit):
        st = self.status
        return {"generatedAtCt": self.clock.format(self.clock.utc_now()), "timeZoneLabel": self.clock.label, "canEdit": can_edit,
                "passwordsSupported": self.protector.available, "passwordMethod": self.protector.method, "passwordNote": self.protector.unavailable_reason,
                "checkerState": st.state, "checkerReason": st.reason, "lastCheckCt": self.clock.format(st.last_run_utc), "nextCheckCt": self.clock.format(st.next_run_utc),
                "pollIntervalSeconds": max(60, self.o.PollIntervalSeconds), "defaultUagPort": self.o.DefaultUagPort, "defaultVCenterPort": self.o.DefaultVCenterPort,
                "defaultNutanixPort": getattr(self.o, "DefaultNutanixPort", 9440),
                "pods": [{"name": p["name"], "env": p.get("env") or ""} for p in self.pods()],
                "environments": self.store.list_envs(),
                "components": self._views(), "credentialSets": [self.view_set(s) for s in self.store.list_sets()]}

    def _protect(self, pw, limit=256, what="password"):
        if not pw:
            return None, None
        if len(pw) > limit:
            return None, f"The {what} is too long."
        if not self.protector.available:
            return None, self.protector.unavailable_reason or "Passwords can't be saved on this server."
        return self.protector.protect(pw), None

    @staticmethod
    def _target(c):
        return f"{kind_label(c['kind'])} {c['name']} ({c['host']})"

    def _out(self, comp=None, error=None, status=200, test=None):
        return {"component": comp, "error": error, "status": status, "test": test}

    on_delete = None
    on_change = None

    def _changed(self):
        if self.on_change:
            try:
                self.on_change()
            except Exception:  # noqa: BLE001
                pass

    def create(self, inp, actor):
        inp, perr = self._check_pod(inp, normalize_kind(inp.get("kind")), None)
        if perr:
            return self._out(error=perr, status=400)
        secret, perr = self._protect(inp.get("password"))
        if perr:
            return self._out(error=perr, status=400)
        c, err, changes = self.store.create(inp, secret, actor)
        if c is None:
            return self._out(error=err, status=400)
        self.audit(actor, "component.create", self._target(c), "; ".join(changes))
        self._cs_env_to_pod(c)
        self._changed()
        return self._out(self.view(c))

    def update(self, cid, inp, actor):
        ex = self.store.get(cid)
        if ex is None:
            return self._out(error="That component no longer exists.", status=404)
        # Environment is chosen only when a component is added or onboarded; Edit keeps it (read-only on the form).
        from ..web import CI  # keep the body case-insensitive; a plain dict() loses credentialSetId, caBundle and clearPassword
        inp = CI(inp)
        inp.pop("env", None)
        inp["envSource"] = ex.get("envSource") or "auto"
        inp, perr = self._check_pod(inp, ex["kind"], ex)
        if perr:
            return self._out(error=perr, status=400)
        secret, perr = self._protect(inp.get("password"))
        if perr:
            return self._out(error=perr, status=400)
        c, err, changes = self.store.update(cid, inp, secret, actor)
        if c is None:
            return self._out(error=err, status=_status_for(err))
        self.audit(actor, "component.update", self._target(c), "No changes." if not changes else "; ".join(changes))
        self._cs_env_to_pod(c)
        self._changed()
        return self._out(self.view(c))

    component_users = None  # set by AppContext -> callable(component_id) returning AD domains that bind with its account

    def delete(self, cid, actor):
        try:
            uses = list(self.component_users(cid)) if self.component_users else []
        except Exception:  # noqa: BLE001
            uses = []
        if uses:
            cur = self.store.get(cid)
            if cur is not None:
                return self._out(error=f"{cur['name']}'s account is used by {', '.join(uses)}. Pick another bind account there first.", status=409)
        c = self.store.delete(cid)
        if c is None:
            return self._out(error="That component no longer exists.", status=404)
        self.audit(actor, "component.delete", self._target(c), f"url={c['url']}; credential set link and cached data removed")
        if self.on_delete:
            try:
                self.on_delete(c)
            except Exception:  # noqa: BLE001
                pass
        self._changed()
        return self._out(self.view(c))

    async def test(self, cid, actor):
        c = self.store.get(cid)
        if c is None:
            return self._out(error="That component no longer exists.", status=404)
        t = await self.probe.test(c)
        t = dict(t, message=cert_message(t["message"], bool(c.get("pin"))))
        t["certState"] = cert_state({"lastTestOk": t["ok"], "lastTestNote": t["message"], "pin": c.get("pin")})
        self.store.record_test(cid, t["ok"], t["message"])
        self.audit(actor, "component.test", self._target(c), ("ok: " if t["ok"] else "failed: ") + t["message"])
        return self._out(self.view(self.store.get(cid) or c), test=t)

    # ---- View & trust a component's certificate (fingerprint pin, audited)
    async def certificate(self, cid):
        from . import certinfo
        c = self.store.get(cid)
        if c is None:
            return None, "That component no longer exists.", 404
        r = await certinfo.inspect(c["host"], c["port"], c.get("caBundle"))
        if r["error"]:
            return None, r["error"], 502
        cert = r["cert"]
        pin = (c.get("pin") or {}).get("sha256")
        return {"componentId": cid, "host": c["host"], "port": c["port"], "subject": cert["subject"], "issuer": cert["issuer"], "sans": cert["sans"],
                "notBeforeCt": self.clock.format(cert["notBeforeUtc"]), "notAfterCt": self.clock.format(cert["notAfterUtc"]), "serial": cert["serial"],
                "sha256": cert["sha256"], "sha256Display": cert["sha256Display"], "selfSigned": cert["selfSigned"],
                "verifyError": r["verifyError"], "trusted": bool(pin) and pin == cert["sha256"], "changed": bool(pin) and pin != cert["sha256"],
                "pinnedSha256": pin}, None, 200

    async def trust(self, cid, sha256, actor):
        """Pins exactly the certificate the user looked at: the server re-reads it and refuses if it isn't the same one."""
        want = tlstrust.norm_fp(sha256)
        if len(want) != 64:
            return None, "Send the SHA-256 fingerprint shown in the dialog.", 400
        info, err, st = await self.certificate(cid)
        if info is None:
            return None, err, st
        if info["sha256"] != want:
            return None, "The server now presents a different certificate than the one you reviewed. Open View & trust again.", 409
        c = self.store.set_pin(cid, want, info["subject"], actor)
        self.audit(actor, "component.cert.trust", self._target(c), f"sha256={want}; subject={info['subject']}; issuer={info['issuer']}; "
                   f"expires={info['notAfterCt']}; reason={info['verifyError'] or 'n/a'}")
        self._changed()
        return self.view(c), None, 200

    def untrust(self, cid, actor):
        c = self.store.get(cid)
        if c is None:
            return None, "That component no longer exists.", 404
        if not c.get("pin"):
            return self.view(c), None, 200
        old = c["pin"]["sha256"]
        c = self.store.clear_pin(cid)
        self.audit(actor, "component.cert.untrust", self._target(c), f"sha256={old} removed")
        self._changed()
        return self.view(c), None, 200

    def save_set(self, sid, inp, actor):
        cur = self.store.get_set(sid) if sid is not None else None
        apikey = str(inp.get("kind") or (cur or {}).get("kind") or "").lower() == "apikey"
        pw = inp.get("password")
        pw = pw.strip() if apikey and isinstance(pw, str) else pw
        secret, perr = self._protect(pw, 8192, "API key") if apikey else self._protect(pw)
        if perr:
            return None, perr, 400
        s, err, change = self.store.save_set(sid, inp, secret, actor)
        if s is None:
            return None, err, _status_for(err)
        self.audit(actor, "credentialset.create" if sid is None else "credentialset.update", f"Credential set {s['name']}", change or "")
        return self.view_set(s), None, 200

    def delete_set(self, sid, actor):
        uses = self._set_uses(sid)
        if uses:
            cur = self.store.get_set(sid)
            if cur is None:
                return None, "That credential set no longer exists.", 404
            return None, f"{cur['name']} is used by {', '.join(uses)}. Pick another credential there first.", 409
        s, err = self.store.delete_set(sid)
        if s is None:
            return None, err, _status_for(err, 409)
        self.audit(actor, "credentialset.delete", f"Credential set {s['name']}", f"type={s.get('kind', 'account')}; account={s['username'] or '-'}")
        return self.view_set(s), None, 200

    # ---- export / import (no secrets either way)
    def export(self):
        sets = {s["id"]: s["name"] for s in self.store.list_sets()}
        return [{"kind": c["kind"], "name": c["name"], "url": c["url"], "pod": c["pod"], "env": c["env"], "enabled": c["enabled"],
                 "credentialSet": sets.get(c.get("credentialSetId"))} for c in self.store.list()]

    def import_rows(self, rows, dry_run, actor):
        if len(rows) > 500:
            return {"created": 0, "updated": 0, "failed": len(rows), "dryRun": dry_run,
                    "lines": [{"line": 0, "name": None, "result": "failed", "error": "Import up to 500 rows at a time."}]}
        sets = {s["name"].lower(): s["id"] for s in self.store.list_sets()}
        lines, created, updated, failed = [], 0, 0, 0

        def line(i, name, result, error=None):
            lines.append({"line": i, "name": name, "result": result, "error": error})
        for i, r in enumerate(rows, 1):
            name = r.get("name")
            kind = normalize_kind(r.get("kind"))
            set_id = None
            cs = r.get("credentialSet")
            if cs and cs.strip():
                set_id = sets.get(cs.strip().lower())
                if set_id is None:
                    failed += 1
                    line(i, name, "failed", f"No credential set named {cs}. Add it first.")
                    continue
            if kind is None:
                failed += 1
                line(i, name, "failed", "Kind must be uag, vcenter, cs or nutanix.")
                continue
            _, host, _, uerr = parse_url(r.get("url"), 9443 if kind == UAG else 9440 if kind == NUTANIX else 443)
            if uerr:
                failed += 1
                line(i, name, "failed", uerr)
                continue
            ex = next((c for c in self.store.list() if c["kind"] == kind and c["host"].lower() == host.lower()), None)
            inp = {"kind": kind, "name": name, "url": r.get("url"), "pod": r.get("pod"), "env": r.get("env"), "username": None, "password": None,
                   "enabled": r.get("enabled", True), "credentialSetId": set_id if set_id is not None else (None if ex is None else 0)}
            if dry_run:
                line(i, name, "would add" if ex is None else "would update")
                if ex is None:
                    created += 1
                else:
                    updated += 1
                continue
            o = self.create(inp, actor) if ex is None else self.update(ex["id"], dict(inp, username=ex["username"]), actor)
            if o["error"]:
                failed += 1
                line(i, name, "failed", o["error"])
            elif ex is None:
                created += 1
                line(i, name, "added")
            else:
                updated += 1
                line(i, name, "updated")
        if not dry_run:
            self.audit(actor, "component.import", "Monitored components", f"{created} added, {updated} updated, {failed} failed")
        return {"created": created, "updated": updated, "failed": failed, "dryRun": dry_run, "lines": lines}


CSV_HEADER = ["kind", "name", "url", "pod", "env", "enabled", "credentialSet"]


def to_csv(rows):
    def q(v):
        v = "" if v is None else str(v)
        if v and v[0] in "=+-@":
            v = "'" + v
        return '"' + v.replace('"', '""') + '"' if any(ch in v for ch in ',"\n\r') else v
    out = [",".join(CSV_HEADER)]
    for r in rows:
        out.append(",".join(q(x) for x in [r["kind"], r["name"], r["url"], r["pod"], r["env"], "true" if r["enabled"] else "false", r["credentialSet"]]))
    return "\r\n".join(out) + "\r\n"


def parse_csv(text):
    rows, row, cell, quoted, i = [], [], [], False, 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quoted:
            if ch == '"' and i + 1 < n and text[i + 1] == '"':
                cell.append('"')
                i += 1
            elif ch == '"':
                quoted = False
            else:
                cell.append(ch)
        elif ch == '"':
            quoted = True
        elif ch == ",":
            row.append("".join(cell))
            cell = []
        elif ch in "\r\n":
            if ch == "\r" and i + 1 < n and text[i + 1] == "\n":
                i += 1
            row.append("".join(cell))
            cell = []
            if any(c for c in row):
                rows.append(row)
            row = []
        else:
            cell.append(ch)
        i += 1
    row.append("".join(cell))
    if any(c for c in row):
        rows.append(row)
    if not rows:
        return []
    head = [h.strip().lstrip("\ufeff").lower() for h in rows[0]]
    out = []
    for r in rows[1:]:
        d = {}
        for j, h in enumerate(head):
            if h not in d:
                d[h] = r[j].strip().lstrip("'") if j < len(r) else ""
        out.append(d)
    return out
