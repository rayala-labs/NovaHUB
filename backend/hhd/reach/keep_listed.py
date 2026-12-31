"""A configured server never drops off a list because one read failed, timed out or came back without it.

Every Connection Server, UAG, vCenter, ESXi host and AD domain row (infrastructure view) and every datastore row (capacity view)
seen in a good read is remembered per pod. When a later read of that pod has the section but not the row, the last-good row is
put back with level 'unknown', status 'UNREACHABLE' (section read failed) or 'NOT REPORTED' (read OK, row absent), and the age of
its data. Rows read now are never changed. Nothing is cached for serving data: this only re-adds rows a read left out.
Kept for RETAIN_S after the last good read (so a server removed from Horizon shows 'not reported' for a week, then goes)."""
from __future__ import annotations

import json
import logging
import os
import threading
import time

from .core import UNKNOWN

log = logging.getLogger("hhd.reach.keep_listed")
RETAIN_S = 7 * 86400
INFRA_KINDS = ("connection-server", "gateway", "virtual-center", "esxi-host", "ad-domain")
CAP_KINDS = ("datastores",)
SAVE_EVERY_S = 300


def _pod_key(p):
    return str(p.get("podId") or p.get("podName") or "").strip().lower()


def _row_key(r):
    return str(r.get("name") or r.get("id") or "").strip().lower()


def _age_text(sec):
    sec = max(0, int(sec))
    if sec < 90:
        return "under 2 min"
    if sec < 5400:
        return f"{sec // 60} min"
    if sec < 172800:
        return f"{sec // 3600} h"
    return f"{sec // 86400} d"


class KeepListed:
    def __init__(self, path=None, clock=None, now=time.time):
        self._lock = threading.Lock()
        self._rows = {}  # (pod, section, row) -> {"row": dict, "at": epoch s}
        self._path, self._clock, self._now = path, clock, now
        self._saved_at, self._dirty = 0.0, False
        self._load()

    # ------------------------------------------------------------------ persistence (restart keeps last-good rows)
    def _load(self):
        if not self._path or not os.path.exists(self._path):
            return
        try:
            with open(self._path, encoding="utf-8") as f:
                for x in json.load(f).get("rows") or []:
                    self._rows[tuple(x["key"])] = {"row": x["row"], "at": float(x["at"])}
        except Exception as ex:  # noqa: BLE001
            log.info("Last-good list not loaded: %s", ex)

    def _save(self, force=False):
        if not self._path or not self._dirty or (not force and self._now() - self._saved_at < SAVE_EVERY_S):
            return
        try:
            tmp = self._path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"rows": [{"key": list(k), "row": v["row"], "at": v["at"]} for k, v in self._rows.items()]}, f, default=str)
            os.replace(tmp, self._path)
            self._saved_at, self._dirty = self._now(), False
        except Exception as ex:  # noqa: BLE001
            log.info("Last-good list not saved: %s", ex)

    def forget(self, name):
        """A server deleted in Settings leaves no kept row behind."""
        n = (name or "").strip().lower()
        if not n:
            return
        with self._lock:
            for k in [k for k in self._rows if k[2] == n or k[2].split(".")[0] == n.split(".")[0]]:
                self._rows.pop(k, None)
                self._dirty = True
        self._save(force=True)

    # ------------------------------------------------------------------ apply
    def _fmt(self, at):
        if self._clock is None:
            return None
        try:
            import datetime as dt
            return self._clock.format(dt.datetime.fromtimestamp(at, dt.timezone.utc))
        except Exception:  # noqa: BLE001
            return None

    def _fill(self, pk, sec_id, rows, failed):
        now = self._now()
        present = set()
        out = list(rows)
        for r in rows:
            if not isinstance(r, dict):
                continue
            k = _row_key(r)
            if not k:
                continue
            present.add(k)
            if not r.get("keptFromLastGood"):
                self._rows[(pk, sec_id, k)] = {"row": {x: v for x, v in r.items() if x not in ("keptFromLastGood", "lastGoodCt", "lastGoodAgeSec")}, "at": now}
                self._dirty = True
        for (p, s, k), v in list(self._rows.items()):
            if p != pk or s != sec_id or k in present:
                continue
            age = now - v["at"]
            if age > RETAIN_S:
                self._rows.pop((p, s, k), None)
                self._dirty = True
                continue
            state = "UNREACHABLE" if failed else "NOT REPORTED"
            ct = self._fmt(v["at"])
            row = dict(v["row"], level=UNKNOWN, status=state, keptFromLastGood=True, lastGoodCt=ct, lastGoodAgeSec=int(age),
                       detail=f"{'Unreachable' if failed else 'Not in the last read'} · last good data {_age_text(age)} old" + (f" ({ct})" if ct else ""))
            if "baseLevel" in row:
                row["baseLevel"] = UNKNOWN
            out.append(row)
        return out

    def apply_pod(self, pod, kind):
        """kind 'infra' (sections[].rows) or 'capacity' (datastores.items). Returns a copy with missing rows put back."""
        if not isinstance(pod, dict):
            return pod
        pk = _pod_key(pod)
        if not pk:
            return pod
        with self._lock:
            if kind == "infra":
                secs = pod.get("sections")
                if not isinstance(secs, list):
                    return pod
                new = []
                for s in secs:
                    if isinstance(s, dict) and s.get("kind") in INFRA_KINDS and isinstance(s.get("rows"), list):
                        rows = self._fill(pk, s["kind"], s["rows"], s.get("availability") not in (None, "ok"))
                        if len(rows) != len(s["rows"]):
                            s = dict(s, rows=rows)
                    new.append(s)
                pod = dict(pod, sections=new)
            else:
                for ck in CAP_KINDS:
                    b = pod.get(ck)
                    if isinstance(b, dict) and isinstance(b.get("items"), list):
                        items = self._fill(pk, ck, b["items"], b.get("availability") not in (None, "ok") or bool(b.get("error")))
                        if len(items) != len(b["items"]):
                            pod = dict(pod, **{ck: dict(b, items=items)})
            self._save()
        return pod

    def apply(self, view, kind):
        """A whole list view ({pods: [...]})."""
        if not isinstance(view, dict) or not isinstance(view.get("pods"), list):
            return view
        return dict(view, pods=[self.apply_pod(p, kind) for p in view["pods"]])


def keeper(c):
    k = c.__dict__.get("_keep_listed")
    if k is None:
        d = getattr(getattr(c, "hosting", None), "data_dir", None)
        k = c.__dict__.setdefault("_keep_listed", KeepListed(os.path.join(d, "listed-last-good.json") if d else None, getattr(c, "clock", None)))
    return k
