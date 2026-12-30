"""After each scheduled poll, build one snapshot from the Hub's caches, put the sections each enabled target wants (its
cadence) in that target's disk queue, then deliver each queue on its own (a slow or failing target never holds up another
target or the poller).

Delivery: POST with the target's auth, retries with the configured backoff on network errors / 408 / 425 / 429 / 5xx. The
receiver answers {status: stored | duplicate}; both remove the file. Another 4xx sets the file aside (.rejected) so the queue
moves on. A full queue (max entries or max age) gets nothing more until it drains or is cleared; while a target that takes
events is full, Events DB rows stay unread-for-push (the watermark waits). Check now: bearer-token targets poll
/ingest/hub/requests/pending and answer each request from the same caches. Redirects are not followed. Tokens and response
bodies are never logged.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit

from . import config as C
from . import serialize as S
from .auth import AuthError, EntraToken, secret_from_ref
from .mask import install, mask
from .queue import DiskQueue

log = logging.getLogger("hhd.push")
install("hhd.push", "hhd.eventsdb")
EVERY_MS = {"hourly": 3_600_000, "daily": 86_400_000}
MAX_PER_DRAIN = 12
MAX_CHECK_REQUESTS = 10
STATE_FILE = "status.json"


@dataclass
class Resp:
    status: int | None
    body: bytes = b""
    error: str | None = None

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8")) if self.body else None
        except ValueError:
            return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def http_transport(method, url, headers, body, timeout):
    from .. import tlstrust
    try:
        ctx = tlstrust.context(urlsplit(url).hostname)
    except Exception:  # noqa: BLE001
        ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with opener.open(req, timeout=timeout) as r:  # noqa: S310 - https only (config.py)
            return Resp(r.status, r.read(65536))
    except urllib.error.HTTPError as ex:
        try:
            raw = ex.read(4096)
        except Exception:  # noqa: BLE001
            raw = b""
        return Resp(ex.code, raw, f"HTTP {ex.code}")
    except Exception as ex:  # noqa: BLE001
        return Resp(None, b"", why(ex))


def why(ex):
    """The reason a connection failed (DNS, refused, timeout, certificate), not just the exception type."""
    r = getattr(ex, "reason", None) or ex
    if isinstance(r, ssl.SSLCertVerificationError):
        return "Certificate not trusted" + (f": {r.verify_message}" if getattr(r, "verify_message", None) else "")
    if isinstance(r, ssl.SSLError):
        return f"TLS failed: {getattr(r, 'reason', None) or type(r).__name__}"
    if isinstance(r, socket.gaierror):
        return "Name not found (DNS)"
    if isinstance(r, ConnectionRefusedError):
        return "Connection refused"
    if isinstance(r, TimeoutError):
        return "Timed out"
    if isinstance(r, OSError) and getattr(r, "strerror", None):
        return f"{type(r).__name__}: {r.strerror}"[:200]
    return f"{type(ex).__name__}: {r}"[:200] if str(r) else type(ex).__name__


def _base(url):
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def _check_detail(t, steps, ok):
    if not ok:
        return "; ".join(f"{s['step']}: {s.get('error') or 'Failed'}" for s in steps if not s["ok"])[:500]
    if t.type != "bearer":
        return "Entra token received. Nothing posted."
    if any(s["step"].startswith("POST") and s["ok"] for s in steps):
        return "Token received. Empty snapshot accepted."
    return "Token received. Nothing posted."


def _ms():
    return int(time.time() * 1000)


class TargetState:
    def __init__(self, folder):
        self.path = os.path.join(folder, STATE_FILE)
        try:
            with open(self.path, encoding="utf-8") as f:
                self.data = json.load(f)
        except (OSError, ValueError):
            self.data = {}

    def update(self, **kv):
        for k in ("lastError", "queueFull"):
            if kv.get(k):
                kv[k] = mask(kv[k])[:300]
        self.data.update(kv)
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.data, f)
            os.replace(tmp, self.path)
        except OSError:
            pass


class PushService:
    def __init__(self, data_dir, inputs, store, events=None, transport=None, now=None, sleep=time.sleep, signer=None, defaults=None,
                 set_secret=None, env=None):
        """inputs: callable(events_taken, now) -> serialize.Inputs (reads caches only). store: config.TargetStore.
        set_secret: callable(credential set id) -> token or None."""
        self.data_dir, self.inputs, self.store, self.events = data_dir, inputs, store, events
        self.defaults = defaults or C.Defaults()
        self.transport, self._now, self.sleep, self.signer = transport or http_transport, now or (lambda: datetime.now(UTC)), sleep, signer
        self.set_secret, self.env = set_secret, env if env is not None else os.environ
        self.qroot = os.path.join(data_dir, "push-queue")
        self._queues, self._states, self._tokens, self._locks = {}, {}, {}, {}
        self._guard = threading.Lock()
        self.last_build = None
        self.kick = threading.Event()

    # ------------------------------------------------------------ config / per target
    def config(self):
        return self.store.load()

    def queue(self, t):
        q = self._queues.get(t.name)
        if q is None or q.max_entries != t.queue_max or q.max_age_h != t.queue_max_age_h:
            q = self._queues[t.name] = DiskQueue(os.path.join(self.qroot, t.name), t.queue_max, t.queue_max_age_h)
        return q

    def state(self, t):
        name = t if isinstance(t, str) else t.name
        s = self._states.get(name)
        if s is None:
            os.makedirs(os.path.join(self.qroot, name), exist_ok=True)
            s = self._states[name] = TargetState(os.path.join(self.qroot, name))
        return s

    def _lock(self, name, kind="drain"):
        with self._guard:
            return self._locks.setdefault((name, kind), threading.Lock())

    def _headers(self, t):
        h = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "NovaHub-push"}
        if t.auth["method"] == "bearer":
            if not t.auth.get("ref"):
                raise AuthError("No token set. Edit the target and pick a token.")
            h["Authorization"] = "Bearer " + secret_from_ref(t.auth["ref"], self.env, self.set_secret)
        else:
            tok = self._tokens.get(t.name)
            if tok is None or tok.auth != t.auth:
                tok = self._tokens[t.name] = EntraToken(t.auth, self.transport, self.signer)
            h["Authorization"] = "Bearer " + tok.get(t.timeout_s)
        return h

    # ------------------------------------------------------------ after a poll
    @staticmethod
    def _due(t, st, now_ms):
        last = st.data.get("due") or {}
        keep = set()
        for sec, cad in t.sections.items():
            if cad == "poll" or (cad in EVERY_MS and now_ms - int(last.get(sec) or 0) >= EVERY_MS[cad] - 30_000):
                keep.add(sec)
        return keep

    def _inputs(self, taken, now):
        inp = self.inputs(taken, now)
        d = self.defaults
        inp.site_hints = inp.site_hints or d.site_hints
        inp.site_labels = inp.site_labels or d.site_labels
        inp.pod_labels = inp.pod_labels or d.pod_labels
        return inp

    def on_poll(self):
        """Synchronous (run in a thread from the poller). Returns the number of queues written to."""
        cfg = self.config()
        targets = [t for t in cfg.targets if t.enabled]
        now = self._now()
        now_ms = int(now.timestamp() * 1000)
        plan, full = {}, []
        for t in targets:
            st, why = self.state(t), self.queue(t).full(now_ms)
            if why:
                full.append(t)
                if st.data.get("queueFull") != why:
                    log.warning("Push %s: %s; nothing more is queued until it drains or is cleared", t.name, why)
                st.update(queueFull=why, lastError=why, lastErrorMs=now_ms)
                continue
            if st.data.get("queueFull"):
                st.update(queueFull=None)
            plan[t.name] = (t, self._due(t, st, now_ms))
        if not plan:
            self.last_build = {"atMs": now_ms, "targets": 0, "fullTargets": [t.name for t in full], "error": None}
            return 0
        want = set().union(*(k for _t, k in plan.values()))
        held = [t.name for t in full if any(t.sections.get(k) != "off" for k in C.WATERMARKED)]
        taken = {}
        if self.events is not None and want & set(C.WATERMARKED) and not held:
            taken = self.events.take()
        envelope, skipped = S.build(self._inputs(taken, now), want, hub_instance=cfg.hub_instance)
        n, events_ok = 0, True
        for t, keep in plan.values():
            st = self.state(t)
            one = S.trim(envelope, keep)
            try:
                if one["pods"]:
                    self.queue(t).put(now_ms, one)
                n += 1
                due = dict(st.data.get("due") or {})
                due.update({k: now_ms for k in keep if t.sections.get(k) in EVERY_MS})
                st.update(due=due)
            except OSError as ex:
                if keep & set(C.WATERMARKED):
                    events_ok = False
                st.update(lastError=f"Queue write failed: {type(ex).__name__}", lastErrorMs=now_ms)
        if taken and events_ok:
            self.events.commit(taken)
        self.last_build = {"atMs": now_ms, "snapshotId": envelope["snapshot_id"], "pods": len(envelope["pods"]), "skippedPods": skipped,
                           "sections": sorted({k for p in envelope["pods"] for k in p["sections"]}), "targets": n,
                           "fullTargets": [t.name for t in full], "eventsHeldBy": held,
                           "events": sum(len(v[1]) for v in taken.values()), "sessions": sum(len(v[2]) for v in taken.values()), "error": None}
        self.kick.set()
        return n

    # ------------------------------------------------------------ delivery
    def _post(self, t, body, url=None):
        """One attempt. Returns ('ok'|'retry'|'reject', message)."""
        try:
            headers = self._headers(t)
        except AuthError as ex:
            return "retry", mask(str(ex))
        r = self.transport("POST", url or t.url, headers, body, t.timeout_s)
        if r.status in (200, 201, 202, 204):
            if t.type == "bearer":
                st = (r.json() or {}).get("status")
                if st not in ("stored", "duplicate"):
                    return "retry", f"HTTP {r.status} without stored/duplicate"
                return "ok", st
            return "ok", f"HTTP {r.status}"
        if r.status == 401 and t.name in self._tokens:
            self._tokens[t.name].invalidate()
            return "retry", "HTTP 401 (token refreshed)"
        if r.status is None or r.status in (408, 425, 429) or r.status >= 500:
            return "retry", r.error or f"HTTP {r.status}"
        return "reject", f"HTTP {r.status}"

    @staticmethod
    def _body(t, envelope):
        return json.dumps(S.SERIALIZERS[t.type](envelope), separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    def drain(self, t):
        """Deliver this target's queue, oldest first, until it is empty, a file keeps failing, or MAX_PER_DRAIN were sent.
        Returns False when a drain for this target is already running."""
        lock = self._lock(t.name)
        if not lock.acquire(blocking=False):
            return False
        try:
            self._drain(t)
            return True
        finally:
            lock.release()

    def _drain(self, t):
        q, st = self.queue(t), self.state(t)
        for _ in range(MAX_PER_DRAIN):
            item = q.oldest()
            if item is None:
                return
            name, envelope = item
            body = self._body(t, envelope)
            outcome, msg = "retry", ""
            for attempt in range(t.retries + 1):
                outcome, msg = self._post(t, body)
                if outcome != "retry" or attempt == t.retries:
                    break
                self.sleep(t.backoff_s[min(attempt, len(t.backoff_s) - 1)])
            now_ms = _ms()
            if outcome == "ok":
                q.remove(name)
                pods = dict(st.data.get("pods") or {})
                for p in envelope.get("pods") or []:
                    pods[p["pod"]] = {"environment": p["environment"], "site": p["site"], "status": p.get("status"), "sections": sorted(p["sections"]),
                                      "capturedAt": envelope.get("captured_at"), "atMs": now_ms}
                st.update(lastOkMs=now_ms, lastSnapshotId=envelope.get("snapshot_id"), lastResult=msg, sent=int(st.data.get("sent", 0)) + 1,
                          pods=pods)
                continue
            if outcome == "reject":
                p = os.path.join(q.folder, name)
                try:
                    os.replace(p, p + ".rejected")
                except OSError:
                    q.remove(name)
                st.update(lastError=f"Rejected: {msg}", lastErrorMs=now_ms, rejected=int(st.data.get("rejected", 0)) + 1)
                log.warning("Push %s: snapshot rejected (%s)", t.name, msg)
                continue
            st.update(lastError=msg, lastErrorMs=now_ms)
            log.warning("Push %s: delivery failed (%s); kept in the queue", t.name, msg)
            return

    # ------------------------------------------------------------ check now (bearer-token targets)
    def _call(self, t, method, path, payload=None, headers=None):
        h = dict(headers or self._headers(t))
        body = None if payload is None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
        return self.transport(method, _base(t.url) + path, h, body, t.timeout_s)

    def poll_requests(self, t):
        """GET pending check requests, then for each: start, push a health snapshot from the caches, complete. Returns the count."""
        if t.type != "bearer":
            return 0
        lock = self._lock(t.name, "check")
        if not lock.acquire(blocking=False):
            return 0
        st = self.state(t)
        try:
            try:
                h = self._headers(t)
            except AuthError as ex:
                st.update(checkNow={"atMs": _ms(), "ok": False, "error": mask(str(ex))[:300]})
                return 0
            r = self._call(t, "GET", f"/ingest/hub/requests/pending?limit={MAX_CHECK_REQUESTS}", headers=h)
            reqs = r.json() if r.status == 200 else None
            if not isinstance(reqs, list):
                st.update(checkNow={"atMs": _ms(), "ok": False, "error": r.error or f"HTTP {r.status}"})
                return 0
            done = 0
            hub = self.config().hub_instance
            for q in reqs[:MAX_CHECK_REQUESTS]:
                rid = q.get("id") if isinstance(q, dict) else None
                if not isinstance(rid, int):
                    continue
                if self._call(t, "POST", f"/ingest/hub/requests/{rid}/start", {"collector_id": hub}, h).status != 200:
                    continue
                ok, msg = self._answer(t, q, hub)
                self._call(t, "POST", f"/ingest/hub/requests/{rid}/complete",
                           {"status": "done" if ok else "failed", "error_message": None if ok else mask(msg)[:500]}, h)
                done += 1
                log.info("Push %s: check-now request %s %s", t.name, rid, "done" if ok else "failed")
            st.update(checkNow={"atMs": _ms(), "ok": True, "error": None, "answered": done,
                                "total": int((st.data.get("checkNow") or {}).get("total") or 0) + done})
            return done
        finally:
            lock.release()

    def _answer(self, t, q, hub):
        env = str(q.get("environment") or "").lower().replace("_", "-")
        site, pod = str(q.get("site") or "").lower(), C.norm(q.get("pod"))
        envelope, _ = S.build(self._inputs({}, self._now()), set(S.CHECK_NOW) & {k for k, v in t.sections.items() if v != "off"},
                              hub_instance=hub)
        envelope["pods"] = [p for p in envelope["pods"] if (not env or p["environment"] == env) and (not site or p["site"] == site)
                            and (not pod or C.norm(p["pod"]) == pod)]
        if not envelope["pods"]:
            return False, "No matching pod on this Hub."
        outcome, msg = self._post(t, self._body(t, envelope))
        return outcome == "ok", msg

    async def run(self, tick=15):
        """One delivery thread and one check-now thread per target at a time; targets never wait for each other."""
        tasks, checks, next_check = {}, {}, {}
        while True:
            try:
                now = time.monotonic()
                for t in self.config().targets:
                    if not t.enabled:
                        continue
                    if (t.name not in tasks or tasks[t.name].done()) and self.queue(t).depth():
                        tasks[t.name] = asyncio.create_task(asyncio.to_thread(self.drain, t))
                    if t.check_now_s and now >= next_check.get(t.name, 0) and (t.name not in checks or checks[t.name].done()):
                        next_check[t.name] = now + t.check_now_s
                        checks[t.name] = asyncio.create_task(asyncio.to_thread(self.poll_requests, t))
            except asyncio.CancelledError:
                raise
            except Exception as ex:  # noqa: BLE001
                log.warning("Push scheduler: %s", type(ex).__name__)
            self.kick.clear()
            for _ in range(tick * 4):
                if self.kick.is_set():
                    break
                await asyncio.sleep(0.25)

    # ------------------------------------------------------------ Settings
    def status(self):
        cfg = self.config()
        out = []
        for t in cfg.targets:
            st, q = self.state(t).data, self.queue(t)
            out.append({"name": t.name, "label": t.label, "type": t.type, "url": t.url, "enabled": t.enabled, "auth": dict(t.auth), "doc": t.doc(),
                        "queueDepth": q.depth(), "queueMax": t.queue_max, "queueMaxAgeHours": t.queue_max_age_h, "oldestQueuedMs": q.oldest_ms(),
                        "queueFull": st.get("queueFull"), "lastOkMs": st.get("lastOkMs"), "lastResult": st.get("lastResult"),
                        "lastSnapshotId": st.get("lastSnapshotId"), "lastError": mask(st.get("lastError")), "lastErrorMs": st.get("lastErrorMs"),
                        "sent": st.get("sent", 0), "rejected": st.get("rejected", 0), "pods": st.get("pods") or {}, "checkNow": st.get("checkNow"),
                        "updatedUtc": t.updated_utc, "updatedBy": t.updated_by})
        return {"hubInstance": cfg.hub_instance, "targets": out, "invalid": [{"name": k, "error": v} for k, v in cfg.errors.items()],
                "lastBuild": self.last_build}

    def check(self, name, post=False):
        """Test: bearer-token target GET /healthz (no auth), the token, GET /ingest/hub/requests/pending and (post) a snapshot with no pods;
        certificate-authenticated target: an Entra token only."""
        t = next((x for x in self.config().targets if x.name == name), None)
        if t is None:
            return None
        steps = []

        def step(label, r, good):
            steps.append({"step": label, "ok": good, "status": r.status, "error": None if good else (r.error or f"HTTP {r.status}")})
        if t.type == "bearer":
            r = self.transport("GET", _base(t.url) + "/healthz", {"Accept": "application/json"}, None, t.timeout_s)
            step("GET /healthz", r, r.status == 200)
        try:
            h = self._headers(t)
            steps.append({"step": "Token", "ok": True, "status": None, "error": None})
        except AuthError as ex:
            return self._check_failed(t, steps, "Token", mask(str(ex))[:300])
        except Exception as ex:  # noqa: BLE001
            return self._check_failed(t, steps, "Token", mask(f"{type(ex).__name__}: {ex}")[:300])
        if t.type == "bearer":
            r = self._call(t, "GET", "/ingest/hub/requests/pending?limit=1", headers=h)
            step("GET /ingest/hub/requests/pending", r, r.status == 200 and isinstance(r.json(), list))
            if post:
                env = {"schema_version": S.SCHEMA_VERSION, "source": S.SOURCE, "hub_instance": self.config().hub_instance,
                       "snapshot_id": str(uuid.uuid4()), "captured_at": S.iso(self._now()), "pods": []}
                r = self.transport("POST", t.url, h, self._body(t, env), t.timeout_s)
                step("POST snapshot (no pods)", r, r.status in (200, 201) and (r.json() or {}).get("status") in ("stored", "duplicate"))
        ok = all(s["ok"] for s in steps)
        if ok:
            self.state(t).update(lastError=None)
        else:
            self._check_failed(t, steps, None, None)
        return {"name": t.name, "ok": ok, "detail": _check_detail(t, steps, ok), "steps": steps}

    def _check_failed(self, t, steps, step, error):
        if step:
            steps.append({"step": step, "ok": False, "status": None, "error": error})
        msg = "; ".join(f"{s['step']}: {s.get('error') or 'Failed'}" for s in steps if not s["ok"])[:500]
        self.state(t).update(lastError=msg[:300], lastErrorMs=_ms())
        return {"name": t.name, "ok": False, "detail": msg, "steps": steps}

    def clear(self, name):
        t = next((x for x in self.config().targets if x.name == name), None)
        if t is None:
            return None
        n = self.queue(t).clear()
        self.state(t).update(queueFull=None)
        return n

    def forget(self, name):
        """After a target is deleted: its queue folder and state go too."""
        if not C._NAME.match(str(name or "")):
            return
        for d in (self._queues, self._states, self._tokens):
            d.pop(name, None)
        path = os.path.realpath(os.path.join(self.qroot, name))
        if os.path.dirname(path) == os.path.realpath(self.qroot) and os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
