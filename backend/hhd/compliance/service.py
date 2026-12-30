"""Monitoring › Compliance. Running versions from the poll snapshot, latest from the maintained list, and KEV CVEs that hit them.
Amber (warn) is only an exploited CVE on a running version (Affected or Check build); being behind is information."""
from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from datetime import datetime, timedelta, timezone

from . import cves as C
from . import feeds as F
from . import versions as V
from .inventory import collect

log = logging.getLogger("hhd.compliance")
SETTING = "compliance"
CHECK_SETTING = "compliance.check"
FEED_EVERY_S = 24 * 3600
RETRY_S = 3600
LOOP_S = 300
CHECK_HOUR = 2  # the daily check (components, feeds, CVE match, Teams) runs once at this hour in the display zone, else only on Refresh
REFRESH_GAP_S = 600
KEEP_SEEN_S = 30 * 86400
NVD_HREF = "https://nvd.nist.gov/vuln/detail/"


class ComplianceService:
    def __init__(self, store, snapshot, settings, clock, fetch_kev=F.fetch_kev, fetch_nvd=F.fetch_nvd_kev, fetch_records=F.fetch_cve_records,
                 now=time.time, fetch_scope=F.fetch_nvd_scope, fetch_omnissa=F.fetch_omnissa, fetch_nvd_cve=F.fetch_nvd_cve):
        self.store, self.snapshot, self.settings, self.clock = store, snapshot, settings, clock
        self.fetch_kev, self.fetch_nvd, self.fetch_records, self._now = fetch_kev, fetch_nvd, fetch_records, now
        self.fetch_scope, self.fetch_omnissa, self.fetch_nvd_cve = fetch_scope, fetch_omnissa, fetch_nvd_cve
        self._last_lookup = 0.0
        self.after_loop = None  # called after each loop pass (new-CVE Teams messages), wired by the app context
        self._lock = threading.Lock()
        self.busy = False
        self._view_lock = threading.Lock()
        self._cache = None
        self.last_build = None  # {"ms", "at", "rows", "cves"} of the last view build (About › Health)
        self.checking = False
        self._seq = 0

    # Settings: vendor feeds on / off (off until an admin turns them on: they are outbound internet reads)
    def config(self):
        try:
            hit = self.settings.get_setting(SETTING)
            d = json.loads(hit[0]) if hit and hit[0] else {}
        except Exception:  # noqa: BLE001
            d = {}
        return {"feeds": d.get("feeds") is True}

    def save_config(self, raw, by):
        feeds = raw.get("feeds")
        if not isinstance(feeds, bool):
            return None, "Vendor feeds: true or false."
        self.settings.set_setting(SETTING, json.dumps({"feeds": feeds}), by, self.clock.utc_now())
        return self.config(), None

    # Vendor feeds
    def refresh_feeds(self):
        """KEV + NVD (hasKev) -> in-scope CVEs. A failed read keeps the last good list. Blocking: run in a thread."""
        with self._lock:
            if self.busy:
                return False
            self.busy = True
        try:
            now = int(self._now())
            try:
                kev, ver = self.fetch_kev()
                self.store.feed_result("kev", True, count=len(kev), version=ver, now=now)
            except Exception as ex:  # noqa: BLE001
                log.warning("Compliance: CISA KEV read failed: %s", ex)
                self.store.feed_result("kev", False, error=str(ex), now=now)
                return False
            prev = self.store.cves()
            try:
                nvd = [C.parse_nvd_cve(c) for c in self.fetch_nvd()]
                self.store.feed_result("nvd", True, count=len(nvd), now=now)
            except Exception as ex:  # noqa: BLE001
                log.warning("Compliance: NVD read failed, keeping the last version ranges: %s", ex)
                self.store.feed_result("nvd", False, error=str(ex), now=now)
                nvd = [{"id": k, "matches": v.get("matches") or {}, "cvss": v.get("cvss"), "severity": v.get("severity"), "summary": v.get("summary")}
                       for k, v in prev.items() if v.get("nvd")]
            items = list(collect(self.snapshot.pods()).values())
            stale = False
            cands = {}
            try:  # every other CVE NVD places on a product we run (not only the exploited ones)
                cpes, kws = C.scope_queries(items)
                fmt = "%Y-%m-%dT%H:%M:%S.000"
                until = datetime.fromtimestamp(now, timezone.utc)
                res = self.fetch_scope(cpes, kws, (until - timedelta(days=119)).strftime(fmt), until.strftime(fmt))
                for kind in ("cpe", "keyword"):
                    for c in res[kind].values():
                        p = C.parse_nvd_cve(c)
                        nvd.append(p)
                        if kind == "keyword" and not p["matches"]:
                            cands[p["id"]] = p
                if res["errors"]:
                    stale = True
                    self.store.feed_result("nvdscope", False, error=f"{len(res['errors'])} of {len(cpes) + len(kws)} queries failed: {res['errors'][0]}", now=now)
                else:
                    self.store.feed_result("nvdscope", True, count=len(res["cpe"]) + len(res["keyword"]), now=now)
            except Exception as ex:  # noqa: BLE001
                stale = True
                log.warning("Compliance: NVD product read failed, keeping the last list: %s", ex)
                self.store.feed_result("nvdscope", False, error=str(ex), now=now)
            omsa = {}
            try:
                omsa = C.omnissa_map(self.fetch_omnissa())
                self.store.feed_result("omnissa", True, count=len(omsa), now=now)
            except Exception as ex:  # noqa: BLE001
                stale = True
                log.warning("Compliance: Omnissa advisory read failed: %s", ex)
                self.store.feed_result("omnissa", False, error=str(ex), now=now)
            recs = C.merge(kev, nvd)
            C.add_omnissa(recs, omsa, datetime.fromtimestamp(now, timezone.utc).year)
            if stale:  # a read failed: what the last good read held stays until the next one works
                for k, v in prev.items():
                    if k not in recs and not v.get("kev", True):
                        recs[k] = v
            self._vendor_ranges(recs, prev, now, cands)
            for cid in self.store.watched():  # CVEs searched and kept: read again here, kept as they were when the read fails
                if cid not in recs:
                    try:
                        rec, _ = self.build(cid)
                        if rec and rec["products"]:
                            recs[cid] = rec
                    except Exception as ex:  # noqa: BLE001
                        log.warning("Compliance: watched %s not read: %s", cid, ex)
                        if cid in prev:
                            recs[cid] = prev[cid]
            self.store.replace_cves(recs, now=now)
            self.store.feed_result("scope", True, count=len(recs), now=now)
            return True
        finally:
            with self._lock:
                self.busy = False

    def _vendor_ranges(self, recs, prev, now, cands=None):
        """The vendor's CVE record for every in-scope CVE on a non-Windows product, and for the keyword hits NVD has no CPE for (those
        join the list when the record names a product we run). A record that fails keeps its last good ranges."""
        cands = cands or {}
        ids = sorted({k for k, r in recs.items() if any(p in C.VENDOR_PRODUCTS for p in r["products"])} | set(cands))
        if not ids:
            return
        try:
            docs = self.fetch_records(ids)
        except Exception as ex:  # noqa: BLE001
            docs = {k: ex for k in ids}
        bad = []
        for k in ids:
            doc = docs.get(k)
            if k not in recs and k in cands:
                prods = C.record_products(doc) if isinstance(doc, dict) else []
                if prods:
                    recs[k] = C.plain(cands[k], C.record_title(doc))
                    recs[k]["products"] = prods
                else:
                    continue
            if isinstance(doc, dict):
                recs[k]["vendorRanges"] = C.parse_cve_record(doc)
            else:
                bad.append(k)
                if (prev.get(k) or {}).get("vendorRanges"):
                    recs[k]["vendorRanges"] = prev[k]["vendorRanges"]
        if bad:
            log.warning("Compliance: CVE record read failed for %d of %d (%s)", len(bad), len(ids), ", ".join(bad[:5]))
            self.store.feed_result("cverecord", False, error=f"{len(bad)} of {len(ids)} failed: {docs.get(bad[0])}", now=now)
        else:
            self.store.feed_result("cverecord", True, count=len(ids), now=now)

    def feeds_due(self, now=None):
        if not self.config()["feeds"] or self.busy:
            return False
        now = int(now if now is not None else self._now())
        f = self.store.feeds().get("kev") or {}
        if f.get("lastTry") and now - f["lastTry"] < RETRY_S:
            return False
        return not f.get("lastOk") or now - f["lastOk"] >= FEED_EVERY_S

    def refresh_allowed(self, now=None):
        """(ok, reason) for Refresh: not running; with feeds on, not within REFRESH_GAP_S of the last feed read."""
        if self.busy or self.checking:
            return False, "A check is running."
        if not self.config()["feeds"]:
            return True, None
        now = int(now if now is not None else self._now())
        last = (self.store.feeds().get("kev") or {}).get("lastTry")
        if last and now - last < REFRESH_GAP_S:
            return False, f"Read {max(1, (now - last) // 60)} min ago; try again in {max(1, (REFRESH_GAP_S - (now - last)) // 60 + 1)} min."
        return True, None

    # Search one CVE (any vendor): what it is and which of our components it hits
    def build(self, cid):
        """One CVE read on its own: the NVD record, the public CVE record and Omnissa's advisory list -> (in-scope record, info).
        Raises when no source has it."""
        doc = self.fetch_records([cid]).get(cid)
        doc = doc if isinstance(doc, dict) else None
        try:
            nvd = self.fetch_nvd_cve(cid)
        except Exception as ex:  # noqa: BLE001
            log.warning("Compliance: NVD read of %s failed: %s", cid, ex)
            nvd = None
        if doc is None and nvd is None:
            raise F.FeedError(f"{cid} is not in the CVE record or NVD")
        n = C.parse_nvd_cve(nvd) if nvd else {"id": cid, "matches": {}, "cvss": None, "severity": None, "summary": None, "published": None}
        meta = (doc or {}).get("cveMetadata") or {}
        cna = ((doc or {}).get("containers") or {}).get("cna") or {}
        if not n.get("summary"):
            n["summary"] = next((str(d.get("value"))[:C.SUMMARY_MAX] for d in cna.get("descriptions") or []
                                 if str(d.get("lang") or "").lower().startswith("en")), None)
        n["published"] = n.get("published") or (meta.get("datePublished") or "")[:10] or None
        rec = C.plain(n, C.record_title(doc))
        rec["vendorRanges"] = C.parse_cve_record(doc) if doc else {}
        rec["products"] = sorted(set(rec["products"]) | set(C.record_products(doc)))
        try:
            recs = {cid: rec}
            C.add_omnissa(recs, C.omnissa_map(self.fetch_omnissa()), datetime.fromtimestamp(self._now(), timezone.utc).year, keep_years=1000)
            rec = recs[cid]
        except Exception as ex:  # noqa: BLE001
            log.warning("Compliance: Omnissa advisory read failed: %s", ex)
        rec["manual"] = True
        info = {"assigner": meta.get("assignerShortName"),
                "other": sorted({f"{a.get('vendor') or ''} {a.get('product') or ''}".strip() for a in cna.get("affected") or []} - {""})[:6]}
        return rec, info

    def _ev(self, rec, it, catalog, decisions, esx=None):
        prod = it["type"]
        cpe = C.windows_cpe(it.get("version"), bool(it.get("server"))) if prod == V.WINDOWS else None
        return C.evaluate(rec, prod, it.get("version"), it.get("build"), cpe_names=cpe, decision=decisions.get((rec["id"], prod)), catalog=catalog,
                          esx=esx)

    def open_hits(self):
        """{CVE id: (record, [component])} for every CVE that is Affected or Check build on a component now (the Teams message input).
        Read off the cached view instead of evaluating every CVE on every component again."""
        recs = self.store.cves()
        out = {}
        for r in self.view()["rows"]:
            for h in r["cves"]:
                if h["state"] in C.HITS and h["id"] in recs:
                    out.setdefault(h["id"], (recs[h["id"]], []))[1].append({
                        "name": r["name"], "type": r["type"], "parent": r["parent"], "pods": r["pods"], "running": r["running"],
                        "state": h["state"], "stateLabel": h["stateLabel"], "reason": h["reason"]})
        return {k: out[k] for k in recs if k in out}

    def lookup(self, cid):
        """(result, error). Needs Vendor feeds on; one search at a time, 3 s apart. Only the CVE id leaves the Hub."""
        res, _, e = self._lookup(cid)
        return res, e

    def _lookup(self, cid):
        cid = str(cid or "").strip().upper()
        if not F._CVE_ID.match(cid):
            return None, None, "CVE: CVE-YYYY-NNNN."
        if not self.config()["feeds"]:
            return None, None, "Turn Vendor feeds on first."
        now = self._now()
        with self._lock:
            if now - self._last_lookup < 3:
                return None, None, "Wait a few seconds between searches."
            self._last_lookup = now
        recs = self.store.cves()
        if cid in recs:
            rec, info = recs[cid], {"assigner": None, "other": []}
        else:
            try:
                rec, info = self.build(cid)
            except Exception as ex:  # noqa: BLE001
                return None, None, str(ex)[:200]
        catalog, decisions = self.store.catalog() + C.advisory_latest(recs), self.store.decisions()
        esx = C.esx_known(dict(recs, **{cid: rec}))
        hits = []
        for key, it, age in self._items(int(now)):
            ev = self._ev(rec, it, catalog, decisions, esx)
            if ev is None or ev[0] == C.UNREAD:
                continue
            hits.append({"key": key, "name": it["name"], "type": it["type"], "typeLabel": V.PRODUCTS[it["type"]], "env": it.get("env"),
                         "pods": it.get("pods") or [], "running": V.display(it["type"], it.get("version"), it.get("build")), "state": ev[0], "stateLabel": C.STATE_LABEL[ev[0]], "reason": ev[1],
                         "fix": C.component_fix(it["type"], [ev[1]])})
        hits.sort(key=lambda h: (h["state"] not in C.HITS, h["typeLabel"], (h["name"] or "").lower()))
        return {"id": cid, "name": rec.get("name"), "summary": rec.get("summary"), "published": rec.get("published"), "cvss": rec.get("cvss"),
                "severity": rec.get("severity"), "kev": bool(rec.get("kev", True)), "assigner": info["assigner"], "other": info["other"],
                "tracked": [V.PRODUCTS[p] for p in rec["products"]], "omsa": rec.get("omsa"), "inList": cid in recs,
                "watched": cid in self.store.watched(), "components": hits, "url": NVD_HREF + cid, "note": self.note_view(self.store.notes().get(cid))}, rec, None

    def note_view(self, n):
        return dict(n, updatedCt=self.clock.format(n["updated"])) if n else None

    def watch(self, cid, by):
        """Keep a searched CVE on the list. Only for a CVE that names a product we run."""
        cid = str(cid or "").strip().upper()
        recs = self.store.cves()
        if cid in recs:
            self.store.add_watch(cid, by, int(self._now()))
            return {"id": cid}, None
        _, rec, e = self._lookup(cid)
        if e:
            return None, e
        if not rec["products"]:
            return None, "Not a product this Hub tracks."
        row, e = self.store.add_watch(cid, by, int(self._now()))
        if e:
            return None, e
        recs[cid] = rec
        self.store.replace_cves(recs, now=int(self._now()))
        return {"id": cid}, None

    def unwatch(self, cid):
        hit = self.store.remove_watch(cid)
        if hit is None:
            return None
        recs = self.store.cves()
        if (recs.get(hit["cve"]) or {}).get("manual"):
            recs.pop(hit["cve"], None)
            self.store.replace_cves(recs, now=int(self._now()))
        return hit

    def note_seen(self):
        items = collect(self.snapshot.pods())
        if items:
            self.store.note_seen(items, now=int(self._now()), keep_s=KEEP_SEEN_S)

    # One check a day (CHECK_HOUR) or on Refresh; between checks the page reads the last result
    def last_check(self):
        try:
            hit = self.settings.get_setting(CHECK_SETTING)
            return int(json.loads(hit[0])["at"]) if hit and hit[0] else None
        except Exception:  # noqa: BLE001
            return None

    def _slot(self, now):
        """Start of the newest daily check slot at or before `now` (epoch s)."""
        z = getattr(self.clock, "zone", None) or timezone.utc
        local = datetime.fromtimestamp(now, z)
        slot = local.replace(hour=CHECK_HOUR, minute=0, second=0, microsecond=0)
        if slot > local:
            slot -= timedelta(days=1)
        return int(slot.timestamp())

    def next_check(self, now=None):
        now = int(now if now is not None else self._now())
        return self._slot(now) + 86400

    def check_due(self, now=None):
        now = int(now if now is not None else self._now())
        last = self.last_check()
        return last is None or last < self._slot(now)

    def check(self, feeds=True, teams=True):
        """Components seen, vendor feeds (when on), CVE match (view build), then the new-CVE Teams check. Blocking: run in a thread."""
        from ..perf import JOBS
        with self._lock:
            if self.checking:
                return False
            self.checking = True
        try:
            with JOBS.track("Compliance: components"):
                self.note_seen()
            if feeds and self.config()["feeds"]:
                with JOBS.track("Compliance: vendor feeds"):
                    self.refresh_feeds()
            with self._view_lock:
                self._cache = None
                self._seq += 1
            self.view()
            if teams and self.after_loop is not None:
                with JOBS.track("Compliance: new-CVE Teams check"):
                    self.after_loop()
            now = int(self._now())
            try:
                self.settings.set_setting(CHECK_SETTING, json.dumps({"at": now}), "system", self.clock.utc_now())
            except Exception as ex:  # noqa: BLE001
                log.debug("Compliance check time not saved: %s", ex)
            return True
        finally:
            self.checking = False

    async def run(self):
        while True:
            try:
                if self.check_due():
                    await asyncio.to_thread(self.check)
            except asyncio.CancelledError:
                raise
            except Exception as ex:  # noqa: BLE001
                log.warning("Compliance check: %s", ex)
            await asyncio.sleep(LOOP_S)

    # View
    def _items(self, now):
        live = collect(self.snapshot.pods())
        out = []
        for k, (data, seen) in self.store.seen().items():
            if k not in live:
                out.append((k, data, now - seen))
        out.extend((k, v, None) for k, v in live.items())
        return out

    def _cve_row(self, rec, state, reason):
        return {"id": rec["id"], "name": rec.get("name"), "state": state, "stateLabel": C.STATE_LABEL[state], "reason": reason,
                "added": rec.get("added"), "due": rec.get("due"), "ransomware": bool(rec.get("ransomware")), "cvss": rec.get("cvss"),
                "severity": rec.get("severity"), "url": NVD_HREF + rec["id"], "kev": bool(rec.get("kev", True)),
                "published": rec.get("published"), "omsa": (rec.get("omsa") or {}).get("id"), "omsaUrl": (rec.get("omsa") or {}).get("url")}

    def clear_view(self):
        with self._view_lock:
            self._cache = None

    def view(self):
        """One build serves every request until a Compliance change (catalog, decision, note, feeds) or the next daily check /
        Refresh. Building is CPU work (every CVE on every component) that holds the interpreter, so it must not run per request."""
        with self._view_lock:
            key = (self.store.gen, self._seq)
            hit = self._cache
            if hit is None or hit[0] != key:
                now = int(self._now())
                t0 = time.perf_counter()
                hit = self._cache = (key, self._build_view(now, self._items(now)))
                self.last_build = {"ms": round((time.perf_counter() - t0) * 1000), "at": now, "rows": len(hit[1]["rows"]), "cves": len(hit[1]["cves"])}
                from ..perf import JOBS
                JOBS.record("Compliance: build view", self.last_build["ms"])
            v = hit[1]
        last = self.last_check()
        return dict(v, feeds=dict(v["feeds"], enabled=self.config()["feeds"], busy=self.busy or self.checking),
                    checkedCt=self.clock.format(last) if last else None, nextCheckCt=self.clock.format(self.next_check()))

    def _build_view(self, now, items):
        manual = self.store.catalog()
        recs = self.store.cves()
        advisory = C.advisory_latest(recs)
        catalog = manual + advisory
        decisions, esx = self.store.decisions(), C.esx_known(recs)
        watched, notes = self.store.watched(), self.store.notes()
        rows, hit_rows = [], {}
        st_memo, ev_memo = {}, {}  # components on the same version share one answer (most ESXi hosts, BIOS, images run the same build)
        for key, it, age in items:
            prod = it["type"]
            sk = (prod, it.get("version"), it.get("build"), it.get("model"))
            if sk not in st_memo:
                st, latest, _, reason = V.status(prod, it.get("version"), it.get("build"), catalog, it.get("model"))
                line = V.latest_in_line(prod, it.get("version"), catalog, it.get("model"))
                if line and (V.compare(prod, it.get("version"), it.get("build"), line["version"], line.get("build")) or 0) >= 0:
                    line = None
                st_memo[sk] = (st, latest, reason, line, V.newest(prod, catalog, it.get("model")))
            st, latest, reason, line, top = st_memo[sk]
            if prod == V.WINDOWS and not it.get("version"):
                reason = "Build not read"
            ek = (prod, it.get("version"), it.get("build"), bool(it.get("server")))
            hits = ev_memo.get(ek)
            if hits is None:
                hits = []
                for rec in recs.values():
                    ev = self._ev(rec, it, catalog, decisions, esx)
                    if ev is None or ev[0] == C.UNREAD:
                        continue
                    hits.append(dict(self._cve_row(rec, *ev), fix=C.component_fix(prod, [ev[1]])))
                hits.sort(key=lambda h: h["added"] or h["published"] or "", reverse=True)
                hits.sort(key=lambda h: (h["state"] not in C.HITS, not h["kev"]))
                ev_memo[ek] = hits
            for h in hits:
                if h["state"] in C.HITS:
                    hit_rows[h["id"]] = hit_rows.get(h["id"], 0) + 1
            exploited = sum(1 for h in hits if h["state"] in C.HITS and h["kev"])
            open_cves = sum(1 for h in hits if h["state"] in C.HITS)
            opened = [h for h in hits if h["state"] in C.HITS]
            fixed_in = C.component_fix(prod, [h["reason"] for h in opened])
            latest_txt = V.display(prod, latest["version"], latest.get("build")) if latest else None
            rk = V.risk([(bool(h["kev"]), h["cvss"]) for h in opened], st)
            rows.append({"key": key, "type": prod, "typeLabel": V.PRODUCTS[prod], "role": it.get("role"), "name": it["name"], "env": it.get("env"),
                         "pods": it.get("pods") or [], "parent": it.get("parent"), "model": it.get("model"), "serviceTag": it.get("serviceTag"),
                         "osName": it.get("osName"), "usedBy": it.get("usedBy"), "version": it.get("version"), "build": it.get("build"),
                         "running": V.display(prod, it.get("version"), it.get("build")),
                         "latest": V.display(prod, latest["version"], latest.get("build")) if latest else None,
                         "latestInLine": V.display(prod, line["version"], line.get("build")) if line else None,
                         "fixedIn": fixed_in, "newest": V.display(prod, top["version"], top.get("build")) if top and top is not latest else None,
                         "risk": rk, "riskLabel": V.RISK_LABEL[rk], "maxCvss": max((h["cvss"] for h in opened if h["cvss"] is not None), default=None),
                         "action": V.action({h["state"] for h in opened}, fixed_in, st, latest_txt, reason),
                         "latestSource": (latest or {}).get("source"), "status": st, "statusLabel": V.STATUS_LABEL[st], "reason": reason,
                         "level": "warn" if exploited else "ok" if st == V.CURRENT else "unknown",
                         "exploited": exploited, "cveCount": open_cves, "cves": hits, "staleMin": None if age is None else age // 60,
                         "gatewayType": it.get("gatewayType"), "address": it.get("address"), "gwStatus": it.get("gwStatus"),
                         "lastContact": it.get("lastContact"), "internal": it.get("internal")})
        rows.sort(key=lambda r: (-r["exploited"], -r["cveCount"], r["typeLabel"], (r["name"] or "").lower()))
        feeds = self.store.feeds()
        fv = {n: dict(f, lastOkCt=self.clock.format(f["lastOk"]), lastTryCt=self.clock.format(f["lastTry"])) for n, f in feeds.items()}
        in_scope = [dict({k: rec.get(k) for k in ("id", "name", "vendor", "product", "added", "due", "ransomware", "cvss", "severity", "summary",
                                                   "action", "products", "nvd", "published")}, rows=hit_rows.get(rec["id"], 0), url=NVD_HREF + rec["id"],
                         vendorRanges=bool(rec.get("vendorRanges")), kev=bool(rec.get("kev", True)), omsa=(rec.get("omsa") or {}).get("id"),
                         omsaUrl=(rec.get("omsa") or {}).get("url"), watched=rec["id"] in watched, note=self.note_view(notes.get(rec["id"])))
                    for rec in recs.values()]
        in_scope.sort(key=lambda r: r["added"] or r["published"] or "", reverse=True)
        in_scope.sort(key=lambda r: (-r["rows"], not r["kev"]))
        summary = {s: sum(1 for r in rows if r["status"] == s) for s in (V.CURRENT, V.PATCH, V.RELEASE, V.UNKNOWN)}
        summary["risk"] = {k: sum(1 for r in rows if r["risk"] == k) for k in V.RISK_LABEL}
        summary.update(total=len(rows), exploited=sum(1 for r in rows if r["exploited"]), cves=sum(1 for c in in_scope if c["rows"]),
                       withCves=sum(1 for r in rows if r["cveCount"]))
        return {"rows": rows, "summary": summary, "cves": in_scope, "catalog": manual, "advisory": advisory,
                "decisions": sorted(decisions.values(), key=lambda d: (d["cve"], d["product"])),
                "feeds": {"enabled": self.config()["feeds"], "busy": self.busy, "kev": fv.get("kev"), "nvd": fv.get("nvd"), "cverecord": fv.get("cverecord"),
                          "nvdscope": fv.get("nvdscope"), "omnissa": fv.get("omnissa"), "scope": fv.get("scope")},
                "products": [{"id": k, "label": v} for k, v in V.PRODUCTS.items()],
                "updatedCt": self.clock.format(self.snapshot.updated_utc) if getattr(self.snapshot, "updated_utc", None) else None}
