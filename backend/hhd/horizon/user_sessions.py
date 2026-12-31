"""One user's Horizon sessions, fast and complete.

The latest session list (the poll cache) answers at once, filtered by SID, then UPN, then sAMAccountName with the domain
compared NetBIOS <-> DNS from Access control > Domains. The live read runs on every pod in parallel with a short timeout, using
Horizon's server-side user filter and the service account's existing tokens, and is merged in. A pod that does not answer in time
is named, so the page never says "no session" until every pod has answered or timed out."""
from __future__ import annotations

import asyncio
import json
import time
import urllib.parse

from .util import as_array, blank

LIVE_TIMEOUT_S = 6.0
_SNAP: dict = {}


def remember(rows, key="local"):
    """Keep the newest full session list per kind (local pod / all pods); every get_sessions call feeds it, for an instant first answer."""
    if rows:
        _SNAP[key] = (time.time(), list(rows))


def snapshot():
    """(newest time, rows) across the kept lists, one row per session id."""
    at, out, seen = 0.0, [], set()
    for t, rows in sorted(_SNAP.values(), key=lambda x: -x[0]):
        at = max(at, t)
        for r in rows:
            k = str(r.get("id") or "").lower()
            if k and k not in seen:
                seen.add(k)
                out.append(r)
    return at, out


def _n(v) -> str:
    return str(v or "").strip().lower().rstrip(".")


def aliases(domains) -> dict:
    """lower-case NetBIOS / DNS name -> NetBIOS name (upper case), from the configured AD domains."""
    out = {}
    for d in domains or []:
        nb = str(d.get("netbios") or "").strip().upper()
        if not nb:
            continue
        for k in (d.get("netbios"), d.get("dnsDomain")):
            if _n(k):
                out[_n(k)] = nb
    return out


def split_user(name):
    """'CORP\\sam' -> ('corp', 'sam', None); 'sam@corp.example' -> ('corp.example', 'sam', 'sam@corp.example'); 'sam' -> (None, 'sam', None)."""
    s = _n(name)
    if not s or s.startswith("s-1-"):
        return None, None, None
    if "\\" in s:
        d, u = s.split("\\", 1)
        return d or None, u or None, None
    if "@" in s:
        u, d = s.split("@", 1)
        return d or None, u or None, s
    return None, s, None


def same_domain(a, b, al) -> bool:
    if not a or not b:
        return True  # one side has no domain: the sAMAccountName decides
    return (al.get(_n(a)) or _n(a)) == (al.get(_n(b)) or _n(b))


def matches(sess, sid=None, upn=None, sam=None, domain=None, al=None) -> bool:
    """SID first (Horizon user_id = AD objectSid), then UPN, then sAMAccountName with NetBIOS <-> DNS domain equivalence."""
    al = al or {}
    uid = _n(sess.get("userId"))
    if sid and uid and uid.startswith("s-1-"):
        if uid == _n(sid):
            return True
    d, u, p = split_user(sess.get("userName"))
    if upn and p and p == _n(upn):
        return True
    return bool(sam and u and u == _n(sam) and same_domain(d, domain, al))


def netbios_login(domain, sam, al) -> str | None:
    """A DNS or NetBIOS domain + sam -> NETBIOS\\sam (the NetBIOS name from the domain config)."""
    if not sam:
        return None
    nb = al.get(_n(domain)) if domain else None
    if not nb and domain:
        first = _n(domain).split(".")[0]
        nb = next((v for k, v in al.items() if k.split(".")[0] == first), None)
    return f"{nb or (domain or '').upper()}\\{sam.lower()}" if (nb or domain) else sam.lower()


def from_cache(sid=None, upn=None, sam=None, domain=None, al=None):
    at, rows = snapshot()
    return at, [r for r in rows if matches(r, sid, upn, sam, domain, al)]


def _flt(sid):
    return urllib.parse.quote(json.dumps({"type": "Equals", "name": "user_id", "value": sid}, separators=(",", ":")), safe="")


async def _pod(h, server, token, sid, name_by_sid, pod_id=None, pod_name=None, local=True):
    raw = await h.get_paged(server, token, f"/rest/inventory/v1/sessions?filter={_flt(sid)}", 200, 5)
    return [h.map_session(i, name_by_sid, local, pod_id, pod_name) for i in raw]


async def _global(h, server, token, sid, name_by_sid):
    raw = as_array(await h.get_json(server, token, f"/rest/inventory/v1/global-sessions?user_id={urllib.parse.quote(sid, safe='')}&page=1&size=200"))
    return [h.map_session(i, name_by_sid, False, i.get("pod_id") if isinstance(i, dict) else None, None) for i in raw]


async def live(h, s, sid, timeout=LIVE_TIMEOUT_S):
    """Every pod in parallel, each bounded by `timeout`: the primary broker and each directly signed-in pod are read with Horizon's
    user_id filter; pods in the federation without their own token are read once through global-sessions?user_id=. Reuses the
    service account's tokens (no sign-in here). Returns (rows, pods) where pods = [{name, state: ok|timeout|error, ms}]."""
    name_by_sid = {}
    label = h.sid_get(sid) if hasattr(h, "sid_get") else None
    if label:
        name_by_sid[sid.lower()] = label
    jobs = [("Primary pod", _pod(h, s.server, s.access_token, sid, name_by_sid))]
    direct = []
    for k, a in (getattr(s, "pod_auth_map", None) or {}).items():
        if getattr(a, "auth_state", "") == "authed" and not blank(getattr(a, "access_token", None)) and not blank(getattr(a, "base_url", None)) \
                and str(a.base_url).rstrip("/").lower() != str(s.server).rstrip("/").lower():
            direct.append(k)
            jobs.append((a.pod_name or k, _pod(h, a.base_url, a.access_token, sid, name_by_sid, k, a.pod_name or k, False)))
    if not direct:
        jobs.append(("Other pods (federation)", _global(h, s.server, s.access_token, sid, name_by_sid)))

    async def run(name, coro):
        t0 = time.perf_counter()
        try:
            rows = await asyncio.wait_for(coro, timeout)
            return name, "ok", rows, round((time.perf_counter() - t0) * 1000)
        except asyncio.TimeoutError:
            return name, "timeout", [], round(timeout * 1000)
        except Exception:  # noqa: BLE001
            return name, "error", [], round((time.perf_counter() - t0) * 1000)
    got = await asyncio.gather(*(run(n, c) for n, c in jobs))
    rows, seen, pods = [], set(), []
    for name, state, rs_, ms in got:
        pods.append({"name": name, "state": state, "ms": ms})
        for r in rs_:
            k = _n(r.get("id"))
            if k and k not in seen:
                seen.add(k)
                rows.append(r)
    return rows, pods


def merge(cached, fresh, complete):
    """Live rows win; cached rows are kept only while some pod hasn't answered (so a logged-off session drops once all answered)."""
    out, seen = [], set()
    for r in fresh:
        seen.add(_n(r.get("id")))
        out.append(r)
    if not complete:
        out += [r for r in cached if _n(r.get("id")) not in seen]
    return out
