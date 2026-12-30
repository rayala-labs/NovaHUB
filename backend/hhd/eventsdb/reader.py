"""Read the Horizon Events database by EventID watermark (SELECT only) and keep the rows for the next push.

Per enabled connection, every run: MAX(EventID), then the session / launch events after the watermark (minus a small overlap
for late commits, capped per run), then their event_data pairs; eventcore turns them into UTC events and sessions with the
push keys. The watermark, the clock memory, the open sessions and the rows not yet pushed are written to one state file
(DataDir/eventsdb/source-<id>.json) in one replace, so a crash never skips or doubles a range.

Reads happen only while at least one push target is enabled, and stop while the rows not yet pushed are over MAX_PENDING
(the watermark waits; nothing is dropped). Every query passes sqlguard. No message text is read (ModuleAndEventText carries
user names). Logs carry counts and EventIDs only.
"""
from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
import time
from datetime import UTC, datetime

from .. import pwsh
from . import eventcore as ec
from .sqlguard import assert_select_only

log = logging.getLogger("hhd.eventsdb")

EVENT_COLS = ("EventID", "EventType", "Module", "Severity", "Node", "UserSID", "DesktopId", "MachineId", "SessionId", "ApplicationId")
MAX_EVENTS_PER_RUN = 20000
MAX_SPAN_IDS = 250000
OVERLAP_IDS = 500
MAX_PENDING = 60000
CONNECT_TIMEOUT_S, COMMAND_TIMEOUT_S, HELPER_TIMEOUT_S = 10, 30, 120
HELPER = pwsh.collector("EventsDbQuery.ps1")


class EventsDbError(RuntimeError):
    """A safe message: no secret, no user data."""


def _types(types):
    for t in types:
        if not t.replace("_", "").isalnum():
            raise EventsDbError("bad event type")
    return ", ".join(f"'{t}'" for t in types)


def q_max(prefix):
    return f"SELECT MAX(e.EventID) AS EventID FROM dbo.{prefix}event AS e WITH (NOLOCK)"


def q_events(prefix, lo, hi, cap, types=ec.DEFAULT_TYPES):
    cols = ", ".join(f"e.{c}" for c in EVENT_COLS)
    return (f"SELECT TOP ({int(cap)}) {cols}, CONVERT(varchar(23), e.[Time], 126) AS LocalTime "
            f"FROM dbo.{prefix}event AS e WITH (NOLOCK) WHERE e.EventID > {int(lo)} AND e.EventID <= {int(hi)} "
            f"AND e.EventType IN ({_types(types)}) ORDER BY e.EventID")


def q_data(prefix, lo, hi):
    names = ", ".join(f"'{n}'" for n in ec.DATA_NAMES)
    return (f"SELECT d.EventID, d.Name, d.StrValue, d.IntValue FROM dbo.{prefix}event_data AS d WITH (NOLOCK) "
            f"WHERE d.EventID > {int(lo)} AND d.EventID <= {int(hi)} AND d.Name IN ({names})")


def default_runner(script, request, timeout):
    if os.name != "nt":
        from . import tds_runner
        return tds_runner.run(request)
    return pwsh.run(script, request, timeout)


class Reader:
    """Guarded SELECTs through the PowerShell helper. credential: (user, password) or None (Windows integrated)."""

    def __init__(self, src, credential=None, runner=None):
        self.src, self.credential, self.runner, self.queries = src, credential, runner or default_runner, 0

    def select(self, sql):
        assert_select_only(sql, self.src["prefix"])
        user, password = self.credential or ("", "")
        req = {"server": self.src["server"], "database": self.src["database"], "query": sql, "connect_timeout_s": CONNECT_TIMEOUT_S,
               "command_timeout_s": COMMAND_TIMEOUT_S, "username": user, "password": password}
        self.queries += 1
        try:
            out, error = self.runner(HELPER, req, HELPER_TIMEOUT_S)
        finally:
            req["password"] = ""
        if error or not isinstance(out, dict) or "error" in out:
            msg = str((out.get("error") if isinstance(out, dict) else None) or error or "No output from the Events DB helper.")
            for s in (password, user):
                if s:
                    msg = msg.replace(s, "***")
            raise EventsDbError(msg[:300])
        rows = out.get("rows") or []
        return rows if isinstance(rows, list) else [rows]  # PowerShell 5.1 unwraps a one-row array


def test_connection(src, credential=None, runner=None):
    """Settings > Test: one guarded SELECT MAX(EventID). Returns (ok, message)."""
    try:
        rows = Reader(src, credential, runner).select(q_max(src["prefix"]))
        top = (rows or [{}])[0].get("EventID")
        return True, f"Connected. Last EventID {top}." if top is not None else "Connected. The event table is empty."
    except Exception as ex:  # noqa: BLE001 - a safe message either way
        return False, str(ex)[:300]


class SourceState:
    """DataDir/eventsdb/source-<id>.json: watermark, clock, sessions and the rows not yet pushed."""

    def __init__(self, folder, sid):
        self.path = os.path.join(folder, f"source-{int(sid)}.json")
        try:
            with open(self.path, encoding="utf-8") as f:
                self.data = json.load(f)
        except (OSError, ValueError):
            self.data = {}

    @property
    def last_id(self):
        v = self.data.get("last_event_id")
        return int(v) if v is not None else None

    def pending(self):
        p = self.data.get("pending") or {}
        return list(p.get("events") or []), dict(p.get("sessions") or {})

    def save(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(self.path), prefix=".source-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self.data, f, separators=(",", ":"))
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


def _session_row(book, key):
    """The /ingest/sessions row plus logon_seconds (AGENT_PENDING to AGENT_CONNECTED; None when either is missing)."""
    r = book.row(key)
    s = book.open[key]
    p, c = s.get("pending"), s.get("connected")
    if p and c:
        try:
            d = (datetime.fromisoformat(c.replace("Z", "+00:00")) - datetime.fromisoformat(p.replace("Z", "+00:00"))).total_seconds()
            r["logon_seconds"] = round(d, 1) if 0 <= d <= 3600 else None
        except ValueError:
            r["logon_seconds"] = None
    else:
        r["logon_seconds"] = None
    return r


def _apply_rows(src, state, last, lo, hi, rows, data_rows, queries, now):
    data = {}
    for d in data_rows:
        v = d.get("StrValue")
        if v in (None, ""):
            v = d.get("IntValue")
        if v not in (None, ""):
            data.setdefault(int(d["EventID"]), {})[str(d["Name"])] = str(v)
    hi = max(hi, last)
    parsed = [ec.from_row(r, data.get(int(r.get("EventID") or -1))) for r in rows]
    events, dups = ec.dedup(e for e in parsed if e is not None and lo < e.event_id <= hi)
    st = state.data
    clock = ec.Clock(dict(src["writerZones"]), src["defaultZone"], dict(st.get("node_offsets") or {}), list(st.get("ref") or []))
    zones = clock.apply(events)
    book = ec.SessionBook.from_state(src["keyPrefix"], st.get("sessions"))
    keys = book.apply(events)
    touched = sorted(k for k in set(keys.values()) if k in book.open)
    sessions = {k: _session_row(book, k) for k in touched}
    expired = book.expire(now)
    book.forget_before(hi - 4 * max(1, OVERLAP_IDS))
    ev_rows = [ec.event_row(e, keys.get(e.event_id)) for e in events]
    pend_ev, pend_s = state.pending()
    seen = {r["event_id"] for r in pend_ev}
    pend_ev.extend(r for r in ev_rows if r["event_id"] not in seen)
    pend_s.update(sessions)
    pr = st.get("pending_read")
    if hi > lo:
        pr = {"from": min(int(pr["from"]), lo) if pr else lo, "to": hi}
    st.update(last_event_id=hi, node_offsets=clock.node_offsets, ref=clock.ref, sessions=book.to_state(),
              pending={"events": pend_ev, "sessions": pend_s}, pending_read=pr, updated_at=now.isoformat())
    return {"rows": len(rows), "events": len(events), "duplicates": dups, "sessions": len(sessions), "openSessions": len(book.open),
            "expired": expired, "zones": zones, "fromEventId": lo, "toEventId": hi, "queries": queries,
            "pendingEvents": len(pend_ev), "pendingSessions": len(pend_s)}


def run_source(src, state, reader, now=None):
    """One direct batch for one connection. The caller saves the updated state."""
    now = now or datetime.now(UTC)
    last = state.last_id
    overlap = OVERLAP_IDS
    top = int((reader.select(q_max(src["prefix"])) or [{}])[0].get("EventID") or 0)
    if last is None:
        last, overlap = top, 0  # a new connection starts at the current end (new events only)
    lo, hi = max(0, last - overlap), min(top, last + MAX_SPAN_IDS)
    rows, data_rows = [], []
    if hi > lo:
        rows = reader.select(q_events(src["prefix"], lo, hi, MAX_EVENTS_PER_RUN))
        if len(rows) >= MAX_EVENTS_PER_RUN:
            hi = int(rows[-1]["EventID"])
        data_rows = reader.select(q_data(src["prefix"], lo, hi))
    return _apply_rows(src, state, last, lo, hi, rows, data_rows, reader.queries, now)


def apply_relay_payload(src, state, payload, sample_id, now=None):
    """Validate and apply one fixed Events DB Relay batch through the same Hub state pipeline."""
    if not isinstance(payload, dict) or payload.get("database") != src["database"]:
        raise EventsDbError("Relay Events DB result does not match this connection.")
    if state.data.get("relay_sample_id") == sample_id:
        return None
    last, rows, data_rows = state.last_id, payload.get("events"), payload.get("data")
    if not isinstance(rows, list) or not isinstance(data_rows, list) or len(rows) > 500 or len(rows) + len(data_rows) > 10_000:
        raise EventsDbError("Relay Events DB result exceeded its row contract.")
    try:
        top, lo, hi = (int(payload[k]) for k in ("lastEventId", "fromEventId", "toEventId"))
    except (KeyError, TypeError, ValueError):
        raise EventsDbError("Relay Events DB result has an invalid watermark.") from None
    if min(top, lo, hi) < 0 or hi > top:
        raise EventsDbError("Relay Events DB result has an invalid range.")
    if last is None:
        if rows or data_rows or not (lo == hi == top):
            raise EventsDbError("A new Relay Events DB connection must start at the current end.")
        last = top
    elif lo != max(0, last - OVERLAP_IDS) or hi < last or hi > last + MAX_SPAN_IDS:
        raise EventsDbError("Relay Events DB result cursor no longer matches Hub state.")
    for row in rows + data_rows:
        try:
            event_id = int(row["EventID"])
        except (KeyError, TypeError, ValueError):
            raise EventsDbError("Relay Events DB result contains an invalid EventID.") from None
        if not lo < event_id <= hi:
            raise EventsDbError("Relay Events DB result contains an out-of-range EventID.")
    counts = _apply_rows(src, state, last, lo, hi, rows, data_rows, 3 if hi > lo else 1, now or datetime.now(UTC))
    state.data["relay_sample_id"] = str(sample_id)
    return counts


class EventsDbService:
    """Background reads for every enabled connection, the rows kept for the push, and status for Settings."""

    def __init__(self, sources, folder, credential_for, active=lambda: True, runner=None, now=time.time, relay_result=None):
        self.sources, self.folder, self.credential_for, self.active, self.runner, self._now = sources, folder, credential_for, active, runner, now
        self.relay_result = relay_result or (lambda _src: None)
        self.status = {}  # source id -> {"atMs", "ok", "error", "counts"}
        self._lock = threading.Lock()

    def _reader(self, src):
        cred, note = self.credential_for(src)
        if note:
            raise EventsDbError(note)
        return Reader(src, cred, self.runner)

    def relay_cursor(self, src):
        return SourceState(self.folder, src["id"]).last_id

    def test(self, src):
        relay = self.relay_result(src)
        if relay is not None:
            if relay.get("payload") is None:
                return False, relay.get("error") or "No Relay sample has been received."
            if relay.get("stale"):
                return False, "The assigned Relay sample is stale."
            top = relay["payload"].get("lastEventId")
            return True, f"Connected through {relay.get('relayName') or 'Relay'}. Last EventID {top}."
        try:
            cred, note = self.credential_for(src)
        except Exception as ex:  # noqa: BLE001
            cred, note = None, str(ex)
        if note:
            return False, note
        return test_connection(src, cred, self.runner)

    def run_once(self):
        """Synchronous (run in a thread). One batch per enabled connection; one failure never stops the others."""
        if not self.active():
            return {}
        out = {}
        with self._lock:
            twice = self.sources.duplicates()
            for src in self.sources.list():
                if not src["enabled"]:
                    continue
                if src["id"] in twice:
                    out[src["id"]] = self.status[src["id"]] = {"atMs": int(self._now() * 1000), "ok": False, "counts": None,
                                                               "error": f"{twice[src['id']]} already collects this database."}
                    continue
                st = SourceState(self.folder, src["id"])
                ev, ss = st.pending()
                if len(ev) + len(ss) >= MAX_PENDING:
                    self.status[src["id"]] = {"atMs": int(self._now() * 1000), "ok": True, "error": None, "held": True,
                                              "counts": {"pendingEvents": len(ev), "pendingSessions": len(ss)}}
                    continue
                try:
                    relay = self.relay_result(src)
                    if relay is None:
                        counts = run_source(src, st, self._reader(src))
                    elif relay.get("payload") is None:
                        raise EventsDbError(relay.get("error") or "No Relay sample has been received.")
                    elif relay.get("stale"):
                        raise EventsDbError("The assigned Relay sample is stale.")
                    else:
                        counts = apply_relay_payload(src, st, relay["payload"], relay["sampleId"])
                        if counts is None:
                            counts = {"relayDuplicate": True, "pendingEvents": len(ev), "pendingSessions": len(ss)}
                    st.save()
                    self.status[src["id"]] = {"atMs": int(self._now() * 1000), "ok": True, "error": None, "counts": counts}
                    if not counts.get("relayDuplicate"):
                        log.info("Events DB %s: %s events, %s sessions, EventID %s-%s", src["id"], counts["events"], counts["sessions"],
                                 counts["fromEventId"], counts["toEventId"])
                except Exception as ex:  # noqa: BLE001
                    msg = str(ex)[:300]
                    self.status[src["id"]] = {"atMs": int(self._now() * 1000), "ok": False, "error": msg, "counts": None}
                    log.warning("Events DB %s read failed: %s", src["id"], type(ex).__name__)
                out[src["id"]] = self.status[src["id"]]
        return out

    def take(self, max_events=10000, max_sessions=5000):
        """Rows not yet pushed, oldest first and capped per connection: {source id: (src, events, sessions, read)}. read is the
        (from, to] EventID range these events cover (for the receiver's gap check), or None. Call commit() once they are in every target's
        queue; what is over the cap goes with the next push."""
        with self._lock:
            got = {}
            for src in self.sources.list():
                st = SourceState(self.folder, src["id"])
                ev, ss = st.pending()
                if ev or ss:
                    ev = sorted(ev, key=lambda r: r["event_id"])
                    part = ev[:max_events]
                    pr = st.data.get("pending_read")
                    read = None
                    if pr and part:
                        read = {"from_event_id": int(pr["from"]), "to_event_id": int(pr["to"]) if len(part) == len(ev) else int(part[-1]["event_id"])}
                    got[src["id"]] = (src, part, list(ss.values())[:max_sessions], read)
            return got

    def commit(self, taken):
        """The taken rows are in every target's queue: drop them from the state (rows read since stay)."""
        with self._lock:
            for sid, (_src, ev, ss, read) in taken.items():
                st = SourceState(self.folder, sid)
                pend_ev, pend_s = st.pending()
                gone = {r["event_id"] for r in ev}
                sent = {r["session_key"]: r for r in ss}
                pend_ev = [r for r in pend_ev if r["event_id"] not in gone]
                pend_s = {k: v for k, v in pend_s.items() if not (k in sent and sent[k] == v)}
                st.data["pending"] = {"events": pend_ev, "sessions": pend_s}
                pr = st.data.get("pending_read")
                if read and pr:
                    st.data["pending_read"] = {"from": read["to_event_id"], "to": pr["to"]} if int(pr["to"]) > read["to_event_id"] else None
                st.save()

    def forget(self, sid):
        try:
            os.unlink(os.path.join(self.folder, f"source-{int(sid)}.json"))
        except OSError:
            pass
        self.status.pop(int(sid), None)

    def view(self, src):
        st = SourceState(self.folder, src["id"])
        ev, ss = st.pending()
        s = self.status.get(src["id"])
        return {"lastEventId": st.last_id, "pendingEvents": len(ev), "pendingSessions": len(ss),
                "openSessions": len(((st.data.get("sessions") or {}).get("open")) or {}),
                "lastRun": None if s is None else {"atMs": s["atMs"], "ok": s["ok"], "error": s["error"], "held": bool(s.get("held"))}}

    async def run(self, every=300, first_delay=90):
        import asyncio
        await asyncio.sleep(first_delay)
        while True:
            try:
                await asyncio.to_thread(self.run_once)
            except asyncio.CancelledError:
                raise
            except Exception as ex:  # noqa: BLE001
                log.warning("Events DB run failed: %s", type(ex).__name__)
            await asyncio.sleep(every)
