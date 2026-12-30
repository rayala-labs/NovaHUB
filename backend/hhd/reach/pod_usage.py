"""Monthly VDI usage (% used) per pod for the Overview KPI scorecard.
Reads only from hub.db (metric_hourly + reach_hourly) and the last poller snapshot — zero Connection Server calls."""
from __future__ import annotations

import datetime as dt
import json
import sqlite3
import time

from .core import env_of

_MON = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_CACHE: dict[tuple, tuple[float, dict]] = {}
_CACHE_TTL_S = 1800.0  # 30-minute in-memory TTL + persistent hub.db cache (refreshed in background)
_BG_REFRESH_S = 1800


class PodUsageCacheStore:
    """Persistent hub.db cache for the monthly VDI KPI scorecard so page loads never wait on a 12-month scan."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._init()

    def _init(self) -> None:
        with sqlite3.connect(self.db_path, timeout=5) as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS pod_usage_cache ("
                "cache_key TEXT PRIMARY KEY, "
                "updated_utc INTEGER NOT NULL, "
                "payload_json TEXT NOT NULL)"
            )

    def get(self, key: str) -> tuple[int, dict] | None:
        try:
            with sqlite3.connect(self.db_path, timeout=5) as c:
                row = c.execute(
                    "SELECT updated_utc, payload_json FROM pod_usage_cache WHERE cache_key = ?",
                    (key,),
                ).fetchone()
            if row and row[1]:
                return int(row[0]), json.loads(row[1])
        except Exception:  # noqa: BLE001
            return None
        return None

    def put(self, key: str, updated_utc: int, payload: dict) -> None:
        try:
            with sqlite3.connect(self.db_path, timeout=5) as c:
                c.execute(
                    "INSERT INTO pod_usage_cache(cache_key, updated_utc, payload_json) VALUES(?, ?, ?) "
                    "ON CONFLICT(cache_key) DO UPDATE SET updated_utc=excluded.updated_utc, payload_json=excluded.payload_json",
                    (key, int(updated_utc), json.dumps(payload)),
                )
        except Exception:  # noqa: BLE001
            pass


def _month_list(now_local: dt.datetime, count: int) -> list[dict]:
    """Last `count` calendar months ending at `now_local`'s month, oldest first."""
    count = max(1, min(24, int(count or 12)))
    y, m = now_local.year, now_local.month
    out = []
    for _ in range(count):
        out.append({"key": f"{y:04d}-{m:02d}", "label": f"{_MON[m - 1]}'{y % 100:02d}"})
        m -= 1
        if m == 0:
            m = 12
            y -= 1
    out.reverse()
    return out


def _month_start_ms(key: str, tz) -> int:
    y, m = int(key[:4]), int(key[5:7])
    return int(dt.datetime(y, m, 1, 0, 0, 0, tzinfo=tz).timestamp() * 1000)


def _month_key_of(ms: int, tz) -> str | None:
    try:
        d = dt.datetime.fromtimestamp(ms / 1000.0, tz=dt.timezone.utc).astimezone(tz)
        return f"{d.year:04d}-{d.month:02d}"
    except (OSError, ValueError, OverflowError):
        return None


def _live_pod_ids(snapshot) -> set[str]:
    out: set[str] = set()
    for p in (snapshot.pods() if snapshot is not None else []):
        pid = str(p.get("podId") or "").strip()
        if pid and not pid.startswith("server:"):
            out.add(pid)
    return out


def _cache_complete(payload: dict | None, live_ids: set[str]) -> bool:
    if not payload or not payload.get("pods"):
        return False
    if not live_ids:
        return True
    cached_ids = {str(r.get("podId") or "").strip() for r in payload.get("pods") or []}
    return live_ids.issubset(cached_ids)


def build_pod_usage_monthly(history, snapshot, clock, months: int = 12, target: int = 95, db_path: str | None = None, use_cache: bool = False) -> dict:
    """Returns monthly peak % used per pod + monthly VDI KPIs (critical alarms, peak sessions, unique users) over `months` months."""
    m_int = max(1, min(24, int(months or 12)))
    t_int = int(target or 95)
    cache_key = (db_path or "", m_int, t_int)
    db_key = f"v3:m={m_int}:t={t_int}"
    live_ids = _live_pod_ids(snapshot)
    if use_cache:
        hit = _CACHE.get(cache_key)
        if hit is not None and (time.monotonic() - hit[0]) < _CACHE_TTL_S and _cache_complete(hit[1], live_ids):
            return hit[1]
        if db_path:
            saved = PodUsageCacheStore(db_path).get(db_key)
            if saved is not None and _cache_complete(saved[1], live_ids):
                _CACHE[cache_key] = (time.monotonic(), saved[1])
                return saved[1]
    now_utc = clock.utc_now()
    tz = getattr(clock, "tz", dt.timezone.utc)
    now_local = now_utc.astimezone(tz)
    m_list = _month_list(now_local, months)
    m_keys = [m["key"] for m in m_list]
    m_set = set(m_keys)
    cur_mkey = m_keys[-1]

    from_ms = _month_start_ms(m_keys[0], tz)
    to_ms = int(now_utc.timestamp() * 1000)

    # 1. Discover pods and their pool -> pod mapping + live capacity from the last snapshot
    pods_meta: dict[str, dict] = {}
    pool_to_pod: dict[str, str] = {}
    for p in (snapshot.pods() if snapshot is not None else []):
        pid = str(p.get("podId") or "").strip()
        if not pid or pid.startswith("server:"):
            continue
        pname = (p.get("podName") or pid).strip()
        env = env_of(pname, p.get("broker"))
        cap = p.get("capacity") or {}
        pools = ((cap.get("pools") or {}).get("items")) or []
        live_sess = 0
        live_mach = 0
        for pl in pools:
            pl_id = str(pl.get("id") or "").strip().lower()
            if pl_id:
                pool_to_pod[pl_id] = pid
            if pl.get("sessions") is not None:
                live_sess += int(pl["sessions"])
            if pl.get("machines") is not None:
                live_mach += int(pl["machines"])
        live_pct = round(100.0 * live_sess / live_mach, 1) if live_mach > 0 else None
        pods_meta[pid] = {
            "podId": pid,
            "name": pname,
            "env": env,
            "liveSessions": live_sess,
            "liveMachines": live_mach,
            "livePct": live_pct,
        }

    # 2. Aggregate hourly pool sessions & machines per (podId, hour_utc)
    # hour_sess[(pid, hour_ms)] = sum of max sessions across pools in that pod
    # hour_mach[(pid, hour_ms)] = sum of max machines across pools in that pod
    hour_sess: dict[tuple[str, int], float] = {}
    hour_mach: dict[tuple[str, int], float] = {}
    pod_hour_sess: dict[tuple[str, int], float] = {}

    if history is not None and pods_meta:
        if pool_to_pod:
            for series, h_ms, _avg, _mn, mx in history.hourly("pool:", from_ms, to_ms):
                parts = series.split(":")
                if len(parts) < 3:
                    continue
                pl_id = parts[1].lower()
                metric = parts[2]
                pid = pool_to_pod.get(pl_id)
                if pid is None or mx is None:
                    continue
                k = (pid, int(h_ms))
                if metric == "sessions":
                    hour_sess[k] = hour_sess.get(k, 0.0) + float(mx)
                elif metric == "machines":
                    hour_mach[k] = hour_mach.get(k, 0.0) + float(mx)

        # Fallback: pod:<podId>:sessions for hours where pool: series were not recorded
        pod_id_ci = {pid.lower(): pid for pid in pods_meta}
        for series, h_ms, _avg, _mn, mx in history.hourly("pod:", from_ms, to_ms):
            parts = series.split(":")
            if len(parts) < 3 or parts[2] != "sessions" or mx is None:
                continue
            pid = pod_id_ci.get(parts[1].lower())
            if pid is None:
                continue
            k = (pid, int(h_ms))
            if k not in hour_sess:
                pod_hour_sess[k] = max(pod_hour_sess.get(k, 0.0), float(mx))

    # 3. Compute monthly peak % used per pod (and the peak sessions / machines that produced it)
    peak_pct: dict[tuple[str, str], float] = {}
    peak_detail: dict[tuple[str, str], dict[str, int]] = {}

    def _record_hour(pid: str, h_ms: int, sess: float, mach: float):
        if mach <= 0:
            return
        mk = _month_key_of(h_ms, tz)
        if mk not in m_set:
            return
        pct = round(100.0 * sess / mach, 1)
        pk = (pid, mk)
        if pk not in peak_pct or pct > peak_pct[pk]:
            peak_pct[pk] = pct
            peak_detail[pk] = {"sessions": int(round(sess)), "machines": int(round(mach)), "at": int(h_ms)}

    for (pid, h_ms), sess in hour_sess.items():
        mach = hour_mach.get((pid, h_ms), 0.0) or float(pods_meta[pid]["liveMachines"])
        _record_hour(pid, h_ms, sess, mach)

    for (pid, h_ms), sess in pod_hour_sess.items():
        mach = float(pods_meta[pid]["liveMachines"])
        _record_hour(pid, h_ms, sess, mach)

    # Seed current month with live snapshot if no hourly sample yet (or if live is higher)
    for pid, meta in pods_meta.items():
        lp = meta["livePct"]
        if lp is not None:
            pk = (pid, cur_mkey)
            if pk not in peak_pct or lp > peak_pct[pk]:
                peak_pct[pk] = lp
                peak_detail[pk] = {"sessions": int(meta["liveSessions"]), "machines": int(meta["liveMachines"]), "at": int(now_utc.timestamp() * 1000)}

    # 4. Build per-pod rows sorted consistently (restricted environment first, then name)
    rows = []
    for pid, meta in sorted(pods_meta.items(), key=lambda kv: (0 if (kv[1]["env"] or "").upper() == "RESTRICTED" else 1, kv[1]["name"].lower())):
        vals = [peak_pct.get((pid, mk)) for mk in m_keys]
        dets = [peak_detail.get((pid, mk)) for mk in m_keys]
        non_null = [(i, v) for i, v in enumerate(vals) if v is not None]
        latest = non_null[-1][1] if non_null else None
        prev = non_null[-2][1] if len(non_null) >= 2 else None
        delta = round(latest - prev, 1) if (latest is not None and prev is not None) else None
        rows.append({
            "podId": pid,
            "name": meta["name"],
            "env": meta["env"],
            "values": vals,
            "details": dets,
            "latest": latest,
            "prev": prev,
            "delta": delta,
            "livePct": meta["livePct"],
            "liveSessions": meta["liveSessions"],
            "liveMachines": meta["liveMachines"],
        })

    # 5. Overall summary (max across pods in each month, matching the KPI scorecard)
    month_max = []
    for i in range(len(m_keys)):
        vs = [r["values"][i] for r in rows if r["values"][i] is not None]
        month_max.append(max(vs) if vs else None)
    nn_max = [v for v in month_max if v is not None]
    month_actual = nn_max[-1] if nn_max else None
    prev_actual = nn_max[-2] if len(nn_max) >= 2 else None
    month_delta = round(month_actual - prev_actual, 1) if (month_actual is not None and prev_actual is not None) else None

    # 6. Additional monthly Team KPIs: Critical Alarms, Peak Concurrent Sessions, Unique Users
    def _kpi_summary(vals: list, target_val=None):
        nn = [v for v in vals if v is not None]
        act = nn[-1] if nn else None
        prv = nn[-2] if len(nn) >= 2 else None
        dlt = round(act - prv, 1) if (act is not None and prv is not None) else None
        return {"values": vals, "target": target_val, "actual": act, "delta": dlt}

    # 6a. Critical alarms per month from hub.db alarms table
    crit_counts = {mk: 0 for mk in m_keys}
    has_alarm_db = False
    if db_path:
        try:
            with sqlite3.connect(db_path, timeout=5) as c:
                for (fs,) in c.execute("SELECT first_seen_utc FROM alarms WHERE peak_level = 'down' AND first_seen_utc >= ?", (from_ms // 1000,)):
                    if fs:
                        fs_i = int(fs)
                        ts_ms = fs_i if fs_i >= 10**11 else fs_i * 1000
                        if ts_ms < from_ms:
                            continue
                        mk = _month_key_of(ts_ms, tz)
                        if mk in crit_counts:
                            crit_counts[mk] += 1
            has_alarm_db = True
        except sqlite3.Error:
            has_alarm_db = False
    crit_vals = [crit_counts[mk] if has_alarm_db else None for mk in m_keys]

    # 6b. Peak concurrent sessions across all pods per month (from pod:*:sessions or hour_sess)
    total_by_hour: dict[int, float] = {}
    for (_pid, h_ms), sess in hour_sess.items():
        total_by_hour[h_ms] = total_by_hour.get(h_ms, 0.0) + sess
    for (_pid, h_ms), sess in pod_hour_sess.items():
        total_by_hour[h_ms] = total_by_hour.get(h_ms, 0.0) + sess
    peak_sess_by_m: dict[str, int] = {}
    for h_ms, tot in total_by_hour.items():
        mk = _month_key_of(h_ms, tz)
        if mk in m_set:
            v = int(round(tot))
            if v > peak_sess_by_m.get(mk, 0):
                peak_sess_by_m[mk] = v
    live_total_sess = sum(m["liveSessions"] for m in pods_meta.values())
    if live_total_sess > peak_sess_by_m.get(cur_mkey, 0):
        peak_sess_by_m[cur_mkey] = live_total_sess
    peak_sess_vals = [peak_sess_by_m.get(mk) for mk in m_keys]

    # 6c. Unique users per month from daily_users
    uniq_by_m: dict[str, int] = {}
    if history is not None and hasattr(history, "unique_by_month"):
        try:
            from_day = f"{m_keys[0]}-01"
            to_day = now_local.strftime("%Y-%m-%d")
            u_res = history.unique_by_month(from_day, to_day)
            if isinstance(u_res, dict):
                for mk, cnt in u_res.items():
                    if mk in m_set and isinstance(cnt, (int, float)):
                        uniq_by_m[mk] = int(cnt)
        except Exception:  # noqa: BLE001
            pass
    uniq_vals = [uniq_by_m.get(mk) for mk in m_keys]

    out = {
        "generatedCt": clock.format(now_utc),
        "target": int(target),
        "months": m_list,
        "pods": rows,
        "monthActual": month_actual,
        "monthDelta": month_delta,
        "kpis": {
            "criticalAlarms": _kpi_summary(crit_vals, target_val=0),
            "peakSessions": _kpi_summary(peak_sess_vals),
            "uniqueUsers": _kpi_summary(uniq_vals),
        },
    }
    if rows:
        _CACHE[cache_key] = (time.monotonic(), out)
        if db_path:
            PodUsageCacheStore(db_path).put(db_key, int(now_utc.timestamp()), out)
    return out


def pod_usage_teams_card(report: dict, hub_url: str | None = None) -> dict:
    """Builds a Teams card (converted to Adaptive Card or MessageCard by notify/monitoring.py) for the Pod Usage scorecard."""
    target = int(report.get("target") or 95)
    actual = report.get("monthActual")
    delta = report.get("monthDelta")
    months = report.get("months") or []
    pods = report.get("pods") or []

    actual_s = f"{round(actual)}%" if actual is not None else "–"
    delta_s = f"{'+' if delta > 0 else ''}{delta:.1f}%" if delta is not None else "–"
    color = "D93025" if (actual is not None and actual >= target) else "D97706" if (actual is not None and actual >= target - 5) else "188038"

    facts = [
        {"name": "Target", "value": f"<{target}%"},
        {"name": "Month Actual", "value": f"{actual_s} ({delta_s})"},
    ]
    recent_idx = list(range(max(0, len(months) - 6), len(months)))
    for p in pods:
        vals = p.get("values") or []
        latest = p.get("latest")
        p_delta = p.get("delta")
        last_det = next((d for d in reversed(p.get("details") or []) if d), None)
        ls = f"{round(latest)}%" if latest is not None else "–"
        if last_det and latest is not None:
            ls += f" ({int(last_det['sessions']):,} / {int(last_det['machines']):,})"
        ds = f" ({'+' if p_delta > 0 else ''}{p_delta:.1f}%)" if p_delta is not None else ""
        trail = ", ".join(
            f"{months[i]['label']} {round(vals[i])}%"
            for i in recent_idx
            if i < len(vals) and vals[i] is not None
        )
        facts.append({"name": p.get("name") or p.get("podId") or "Pod", "value": f"{ls}{ds}" + (f" · {trail}" if trail else "")})

    sec: dict = {
        "activityTitle": "VDI Usage by Pod — Monthly Peak %",
        "activitySubtitle": f"Target <{target}% · Actual {actual_s} ({delta_s}) · {report.get('generatedCt') or ''}".strip(" ·"),
        "facts": facts,
        "markdown": True,
    }
    card: dict = {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": color,
        "summary": f"VDI Usage by Pod: {actual_s} (target <{target}%)",
        "sections": [sec],
    }
    if hub_url:
        base = hub_url.rstrip("/")
        card["potentialAction"] = [{"@type": "OpenUri", "name": "Open VDI KPIs in Nova Hub", "targets": [{"os": "default", "uri": f"{base}/#/overview/kpis"}]}]
    return card


_DEFAULT_SCHED = {
    "enabled": False,
    "cadence": "monthly",
    "dayOfMonth": 1,
    "dayOfWeek": 0,
    "timeCt": "08:00",
    "webhookIds": [],
    "target": 95,
    "lastRunKey": None,
    "lastSentCt": None,
    "lastStatus": None,
}


class PodUsageScheduleStore:
    """Persists the scheduled Teams post config for Pod Usage in hub.db."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        with self._conn() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS pod_usage_schedule(
                id INTEGER PRIMARY KEY CHECK(id = 1),
                cfg TEXT NOT NULL,
                updated_utc TEXT NOT NULL
            )""")

    def _conn(self):
        return sqlite3.connect(self.db_path, timeout=5)

    def get(self) -> dict:
        with self._conn() as c:
            r = c.execute("SELECT cfg FROM pod_usage_schedule WHERE id = 1").fetchone()
        if not r:
            return dict(_DEFAULT_SCHED)
        try:
            d = json.loads(r[0])
            return {**_DEFAULT_SCHED, **(d if isinstance(d, dict) else {})}
        except ValueError:
            return dict(_DEFAULT_SCHED)

    def save(self, patch: dict) -> dict:
        cur = self.get()
        if "enabled" in patch:
            cur["enabled"] = bool(patch["enabled"])
        if patch.get("cadence") in ("monthly", "weekly", "daily"):
            cur["cadence"] = patch["cadence"]
        if "dayOfMonth" in patch:
            cur["dayOfMonth"] = max(1, min(28, int(patch["dayOfMonth"] or 1)))
        if "dayOfWeek" in patch:
            cur["dayOfWeek"] = max(0, min(6, int(patch["dayOfWeek"] or 0)))
        if isinstance(patch.get("timeCt"), str) and len(patch["timeCt"]) == 5 and patch["timeCt"][2] == ":":
            hh, mm = patch["timeCt"].split(":", 1)
            if hh.isdigit() and mm.isdigit() and 0 <= int(hh) <= 23 and 0 <= int(mm) <= 59:
                cur["timeCt"] = f"{int(hh):02d}:{int(mm):02d}"
        if isinstance(patch.get("webhookIds"), list):
            cur["webhookIds"] = [str(x).strip() for x in patch["webhookIds"] if str(x).strip()]
        if "target" in patch:
            cur["target"] = max(1, min(100, int(patch["target"] or 95)))
        for k in ("lastRunKey", "lastSentCt", "lastStatus"):
            if k in patch:
                cur[k] = patch[k]
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._conn() as c:
            c.execute("INSERT OR REPLACE INTO pod_usage_schedule(id, cfg, updated_utc) VALUES(1, ?, ?)", (json.dumps(cur), now))
        return cur


def schedule_due_key(cfg: dict, now_local: dt.datetime) -> str | None:
    """Returns 'YYYY-MM-DD' when the scheduled Teams post is due now and has not yet run today, else None."""
    if not cfg.get("enabled") or not cfg.get("webhookIds"):
        return None
    run_key = now_local.strftime("%Y-%m-%d")
    if cfg.get("lastRunKey") == run_key:
        return None
    cadence = cfg.get("cadence") or "monthly"
    if cadence == "monthly" and now_local.day != int(cfg.get("dayOfMonth") or 1):
        return None
    if cadence == "weekly" and now_local.weekday() != int(cfg.get("dayOfWeek") or 0):
        return None
    t = str(cfg.get("timeCt") or "08:00")
    try:
        hh, mm = int(t[:2]), int(t[3:5])
    except (ValueError, IndexError):
        hh, mm = 8, 0
    if (now_local.hour, now_local.minute) < (hh, mm):
        return None
    return run_key


def post_pod_usage_to_teams(c, webhook_ids: list[str] | None = None, target: int = 95, by: str = "admin") -> tuple[dict | None, str | None]:
    """Posts the current 12-month Pod Usage scorecard to one or more configured Teams webhooks."""
    notifier = getattr(c, "notifier", None)
    if notifier is None or not hasattr(notifier, "webhook_send"):
        return None, "Teams notifier is not configured."
    st = getattr(notifier, "settings", None)
    all_hooks = (st.webhooks() if st is not None and hasattr(st, "webhooks") else []) or []
    ids = [str(x).strip() for x in (webhook_ids or []) if str(x).strip()]
    if not ids:
        ids = [h["id"] for h in all_hooks if h.get("enabled") and h.get("configured")]
    if not ids:
        return None, "No enabled Teams webhook found. Configure one under Monitoring › Teams."
    report = build_pod_usage_monthly(c.history, c.tree_snapshot, c.clock, months=12, target=target, db_path=getattr(c, "db_path", None), use_cache=True)
    hub_url = None
    try:
        hub_url = (st.view().get("hubUrl") if st is not None and hasattr(st, "view") else None) or None
    except Exception:  # noqa: BLE001
        hub_url = None
    card = pod_usage_teams_card(report, hub_url=hub_url)
    results = []
    for hid in ids:
        out, e = notifier.webhook_send(hid, card, kind="report", by=by, component="pod-usage")
        results.append(out if out is not None else {"webhook": hid, "status": "error", "reason": e})
    accepted = sum(1 for r in results if r.get("status") == "accepted")
    return {"sent": accepted, "total": len(results), "results": results}, None


def refresh_pod_usage_cache(c, months: int = 12, target: int = 95, force: bool = False) -> bool:
    """Background refresh of the persisted hub.db VDI KPI cache (every 30 min, zero CS load)."""
    db_path = getattr(c, "db_path", None)
    if not db_path:
        return False
    live_ids = _live_pod_ids(getattr(c, "tree_snapshot", None))
    if not live_ids:
        return False
    db_key = f"v3:m={int(months)}:t={int(target)}"
    now_s = int(c.clock.utc_now().timestamp())
    if not force:
        saved = PodUsageCacheStore(db_path).get(db_key)
        if saved is not None and _cache_complete(saved[1], live_ids) and (now_s - saved[0]) < _BG_REFRESH_S:
            return False
    build_pod_usage_monthly(c.history, c.tree_snapshot, c.clock, months=months, target=target, db_path=db_path, use_cache=False)
    return True


def tick_pod_usage_schedule(c) -> bool:
    """Called from the 60 s background tick in app.py; keeps hub.db cache warm and posts to Teams when due (zero CS load)."""
    db_path = getattr(c, "db_path", None)
    if not db_path:
        return False
    try:
        refresh_pod_usage_cache(c, months=12, target=95)
    except Exception:  # noqa: BLE001
        pass
    store = PodUsageScheduleStore(db_path)
    cfg = store.get()
    tz = getattr(c.clock, "tz", dt.timezone.utc)
    now_local = c.clock.utc_now().astimezone(tz)
    run_key = schedule_due_key(cfg, now_local)
    if not run_key:
        return False
    out, e = post_pod_usage_to_teams(c, webhook_ids=cfg.get("webhookIds"), target=int(cfg.get("target") or 95), by="schedule")
    status = "error: " + e if e else f"{out['sent']}/{out['total']} accepted"
    store.save({"lastRunKey": run_key, "lastSentCt": c.clock.format(c.clock.utc_now()), "lastStatus": status})
    return True
