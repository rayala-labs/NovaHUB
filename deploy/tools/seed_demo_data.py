"""Seed a separate Nova Hub demo database with sample data for local UI review.

HHD_DEMO_DB must name the database. A database that holds real components or credential sets is refused.

Writes environments, monitored components + credential set (via DPAPI as this process),
view_cache Horizon payloads, session-flow history, metrics, and open alarms into hub.db.
Run elevated under the same Windows account as the NovaHub service when possible so DPAPI
blobs stay readable; otherwise components are still listed and view_cache drives the dashboards.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import time
from pathlib import Path

DB = Path(os.environ.get("HHD_DEMO_DB") or "")
NOW_MS = int(time.time() * 1000)
NOW_CT = time.strftime("%I:%M %p").lstrip("0")
IDENT = "https://sample-cs01.example.invalid|demo\\svc-nova-ro"


def connect():
    c = sqlite3.connect(str(DB), timeout=30)
    c.execute("PRAGMA busy_timeout=30000")
    return c


def dumps(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def sec(kind, label, level, rows):
    out_rows = []
    for i, row in enumerate(rows):
        name, lv = row[0], row[1]
        detail = row[2] if len(row) > 2 else None
        item = {
            "kind": kind, "name": name, "id": name, "level": lv,
            "status": "OK" if lv == "ok" else ("Warning" if lv == "warn" else "Down"),
            "detail": detail,
        }
        if kind == "connection-server":
            item.update(sessions=410 + i * 137, version="2406", build="8.13.0-23456789",
                        certDaysLeft=212 - i * 40, servicesOk=5, servicesTotal=5, replOk=3, replTotal=3,
                        metrics=None, metricsNote="Not reported by Horizon.")
        if kind == "gateway" and detail and "sessions" in detail:
            try:
                item["sessions"] = int(detail.split()[0])
            except ValueError:
                pass
        out_rows.append(item)
    return {"kind": kind, "label": label, "availability": "ok", "level": level, "verify": False, "rows": out_rows}


def pod(pid, name, site_key, level, score, sessions, uag_level, vc):
    return {
        "podId": pid, "podName": name, "local": pid == "p1", "scope": "ok", "siteKey": site_key,
        "siteName": name, "healthScore": score, "level": level, "sessions": sessions, "broker": "sample-cs01.example.invalid",
        "env": "Lab" if name.endswith("Lab") else "Prod",
        "sections": [
            sec("connection-server", "Connection Servers", "ok",
                [["sample-cs01.example.invalid", "ok"], ["sample-cs02.example.invalid", "ok"]]),
            sec("gateway", "Gateways", uag_level,
                [["sample-uag01.example.invalid", "ok", "1730 sessions"],
                 ["sample-uag02.example.invalid", uag_level,
                  "1533 sessions" if uag_level == "ok" else "0 sessions · Blast edge service down"]]),
            sec("virtual-center", "vCenter Servers", "ok", [[vc, "ok"]]),
            sec("esxi-host", "ESXi hosts", "ok",
                [["sample-esx01.example.invalid", "ok"], ["sample-esx02.example.invalid", "ok"]]),
            sec("ad-domain", "AD domains", "ok", [["sample.invalid", "ok"]]),
            sec("saml", "SAML authenticators", "warn" if level == "warn" else "ok",
                [["sample-idp", "warn" if level == "warn" else "ok",
                  "Metadata expires in 12 days" if level == "warn" else None]]),
            sec("events-db", "Events database", "ok", [["sample-sql01.example.invalid", "ok"]]),
        ],
    }


PODS = [
    pod("p1", "Site A Prod", "site-a-prod", "ok", 98, 1842, "ok", "sample-vc01.example.invalid"),
    pod("p2", "Site B Prod", "site-b-prod", "warn", 84, 1310, "ok", "sample-vc02.example.invalid"),
    pod("p3", "Site A Lab", "site-a-lab", "down", 61, 402, "down", "sample-lab-vc01.example.invalid"),
    pod("p4", "Site B Lab", "site-b-lab", "ok", 96, 377, "ok", "sample-lab-vc02.example.invalid"),
]


def _cnt(pairs, total):
    """Match GET /api/reach/clients ReachCount shape (key/label/count/percent/level)."""
    labels = {
        "CONNECTED": "Connected", "DISCONNECTED": "Disconnected", "IDLE": "Idle",
        "BLAST": "Blast", "PCOIP": "PCoIP", "RDP": "RDP", "direct": "Direct",
    }
    n = max(total, 1)
    return [
        {
            "key": key, "label": labels.get(key, key), "count": count,
            "percent": round(100 * count / n), "level": "ok",
        }
        for key, count in pairs
    ]


def mix(sessions, connected, disconnected, idle, **extra):
    # Dashboard donuts / SessionFlow expect ReachClientMix, not name/sessions rows.
    pending = max(0, sessions - connected - disconnected - idle)
    return {
        "sessions": sessions,
        "outdatedClients": max(1, int(sessions * 0.003)),
        "versions": [],
        "states": _cnt([
            ("CONNECTED", connected),
            ("DISCONNECTED", disconnected),
            ("IDLE", idle),
            *( [("PENDING", pending)] if pending else [] ),
        ], sessions),
        "protocols": _cnt([
            ("BLAST", int(sessions * 0.86)),
            ("PCOIP", int(sessions * 0.12)),
            ("RDP", sessions - int(sessions * 0.86) - int(sessions * 0.12)),
        ], sessions),
        "clientTypes": _cnt([
            ("Windows", int(sessions * 0.71)),
            ("macOS", int(sessions * 0.14)),
            ("HTML Access", int(sessions * 0.10)),
            ("Linux", sessions - int(sessions * 0.71) - int(sessions * 0.14) - int(sessions * 0.10)),
        ], sessions),
        "gateways": _cnt([
            ("sample-uag01", int(sessions * 0.44)),
            ("sample-uag02", int(sessions * 0.39)),
            ("direct", sessions - int(sessions * 0.44) - int(sessions * 0.39)),
        ], sessions),
        **extra,
    }


def build_infra():
    return {
        "generatedAtCt": NOW_CT, "timeZoneLabel": "CT", "pods": PODS,
        "totals": {"pods": len(PODS), "connectionServers": 8, "gateways": 8, "vCenters": 4, "esxiHosts": 8},
    }


def build_capacity():
    pools = []
    for name, sess, free, level in [
        ("W11-Agents", 900, 40, "ok"), ("W11-Techs", 720, 28, "ok"), ("LAB-Agents", 540, 12, "warn"),
        ("LAB-Techs", 360, 18, "ok"), ("W10-Legacy", 320, 8, "ok"),
    ]:
        pools.append({
            "id": name, "name": name, "level": level, "sessions": sess, "machines": sess + free,
            "free": free, "available": free, "status": "Enabled",
        })
    farms = [
        {"id": "sample-rds-farm-01", "name": "sample-rds-farm-01", "level": "ok", "sessions": 40, "hosts": 4},
        {"id": "sample-rds-farm-02", "name": "sample-rds-farm-02", "level": "ok", "sessions": 47, "hosts": 3},
        {"id": "sample-rds-farm-04", "name": "sample-rds-farm-04", "level": "ok", "sessions": 61, "hosts": 5},
    ]
    pods = []
    for p in PODS:
        pods.append({
            "podId": p["podId"], "podName": p["podName"], "level": p["level"], "local": p["local"],
            "availability": "ok", "pools": {"level": "ok", "items": pools}, "farms": {"level": "ok", "items": farms},
            "rdsHosts": {"level": "ok", "items": []}, "datastores": {"level": "ok", "items": []},
            "problemMachines": {"level": "warn" if p["level"] != "ok" else "ok", "items": [
                {"id": "vm-bad-1", "name": "VDI-W11-BAD01", "level": "down", "pool": "W11-Agents", "detail": "Agent unreachable"}
            ] if p["podId"] == "p3" else []},
        })
    return {
        "generatedAtCt": NOW_CT, "timeZoneLabel": "CT", "pods": pods,
        "totals": {"problemMachines": 1, "problemMachinesDown": 1, "poolsFlagged": 1, "farmsFlagged": 0,
                   "rdsHostsHot": 0, "datastoresLow": 0},
    }


def build_clients():
    total = mix(3931, 3066, 590, 275)
    pods = []
    for p, sess, conn, disc, idle in [
        (PODS[0], 1842, 1500, 220, 122), (PODS[1], 1310, 1000, 200, 110),
        (PODS[2], 402, 300, 70, 32), (PODS[3], 377, 266, 100, 11),
    ]:
        pods.append({
            "podId": p["podId"], "podName": p["podName"], "local": p["local"],
            "availability": "ok", "level": p["level"], "truncated": False, "mix": mix(sess, conn, disc, idle),
        })
    return {
        "generatedAtCt": NOW_CT, "timeZoneLabel": "CT", "level": "ok",
        "minClientVersions": {}, "total": total, "pods": pods,
    }


def build_uag():
    apps = []
    for name, level, sessions in [
        ("sample-uag01.example.invalid", "ok", 1730),
        ("sample-uag02.example.invalid", "ok", 1533),
        ("sample-uag03.example.invalid", "down", 0),
        ("sample-uag04.example.invalid", "ok", 668),
    ]:
        apps.append({
            "name": name, "level": level, "status": "OK" if level == "ok" else "Down",
            "sessions": sessions, "version": "2406", "detail": None if level == "ok" else "Blast edge service down",
            "services": [{"name": "Blast", "level": level}, {"name": "PCoIP", "level": "ok"}],
        })
    return {"generatedAtCt": NOW_CT, "timeZoneLabel": "CT", "configured": True, "level": "down",
            "appliances": apps, "missing": [], "note": None}


def _ge(gid, name, kind, sessions, machines=None):
    pods = [
        {"podId": "p3", "podName": "Site A Lab", "sessions": int(sessions * 0.55)},
        {"podId": "p4", "podName": "Site B Lab", "sessions": sessions - int(sessions * 0.55)},
    ]
    return {
        "id": gid, "name": name, "kind": kind, "sessions": sessions,
        "connected": int(sessions * 0.8), "disconnected": sessions - int(sessions * 0.8),
        "byPod": pods, "protocols": [], "envs": ["Lab"], "env": "Lab",
        "podNames": [p["podName"] for p in pods],
        "sessionPools": [f"{p['podId']}-{gid}-pool" for p in pods] if kind == "DESKTOP" else [],
        "sessionApps": [] if kind == "DESKTOP" else [
            {"podId": p["podId"], "podName": p["podName"], "names": [name.replace("GA-", "").lower()]} for p in pods
        ],
        "capacity": {
            "pools": 2 if kind == "DESKTOP" else 1, "pods": 2,
            "machines": machines, "available": None if machines is None else max(0, machines - sessions - 12),
            "inUse": sessions if kind == "DESKTOP" else None,
            "usedPercent": None if not machines else round(1000 * sessions / machines) / 10,
            "problemMachines": 12 if machines else None,
        },
    }


def build_global():
    ents = [
        _ge("ge1", "GE-W11-Agents", "DESKTOP", 1620, 2000),
        _ge("ge2", "GE-W11-Techs", "DESKTOP", 744, 900),
        _ge("ge3", "GE-W10-Legacy", "DESKTOP", 212, 400),
        _ge("ga1", "GA-Outlook", "APPLICATION", 388),
        _ge("ga2", "GA-Teams", "APPLICATION", 301),
        _ge("ga3", "GA-CRM", "APPLICATION", 117),
    ]
    return {
        "generatedAtCt": NOW_CT, "timeZoneLabel": "CT", "restrictedConfigured": True, "missing": [],
        "federations": [{
            "key": "lab", "label": "Site A Lab, Site B Lab", "restricted": False, "env": "Lab",
            "availability": "ok", "level": "ok", "sessions": sum(e["sessions"] for e in ents),
            "sessionsWithoutEntitlement": 12, "truncated": False,
            "pods": [
                {"podId": "p3", "podName": "Site A Lab", "env": "Lab", "availability": "ok", "sessions": 1500},
                {"podId": "p4", "podName": "Site B Lab", "env": "Lab", "availability": "ok", "sessions": 1500},
            ],
            "entitlements": ents,
        }],
    }


def seed_envs(c):
    for name in ("Prod", "Lab", "DR"):
        c.execute(
            "INSERT OR IGNORE INTO environments(name, created_utc, created_by) VALUES (?,?,?)",
            (name, NOW_MS, "demo-seed"),
        )


def seed_components(c):
    # Credential set with a Memory-style placeholder; service may not decrypt — identity still needs a blob.
    # Prefer empty secret + username so list UI works; view_cache is what fills the dashboard.
    c.execute("DELETE FROM monitored_components")
    c.execute("DELETE FROM credential_sets")
    c.execute("DELETE FROM federation_pods")
    c.execute("DELETE FROM federation_cs")
    try:
        from hhd.security.secrets import default_secret_protector
        prot = default_secret_protector()
        secret = prot.protect("DemoOnly-NotARealPassword!") if prot.available else b"T:odem"
    except Exception:
        secret = b"T:odem"
    c.execute(
        "INSERT INTO credential_sets(name,username,secret,created_utc,updated_utc,updated_by,kind) VALUES (?,?,?,?,?,?,?)",
        ("Demo Horizon RO", r"DEMO\svc-nova-ro", secret, NOW_MS, NOW_MS, "demo-seed", "account"),
    )
    sid = c.execute("SELECT id FROM credential_sets WHERE name=?", ("Demo Horizon RO",)).fetchone()[0]
    comps = [
        ("cs", "sample-cs01", "https://sample-cs01.example.invalid", "sample-cs01.example.invalid", 443, "Site A Prod", "Prod"),
        ("cs", "sample-cs02", "https://sample-cs02.example.invalid", "sample-cs02.example.invalid", 443, "Site A Prod", "Prod"),
        ("cs", "sample-lab-cs01", "https://sample-lab-cs01.example.invalid", "sample-lab-cs01.example.invalid", 443, "Site A Lab", "Lab"),
        ("uag", "sample-uag01", "https://sample-uag01.example.invalid:9443", "sample-uag01.example.invalid", 9443, "Site A Prod", "Prod"),
        ("uag", "sample-uag02", "https://sample-uag02.example.invalid:9443", "sample-uag02.example.invalid", 9443, "Site A Prod", "Prod"),
        ("vcenter", "sample-vc01", "https://sample-vc01.example.invalid", "sample-vc01.example.invalid", 443, "Site A Prod", "Prod"),
        ("vcenter", "sample-vc02", "https://sample-vc02.example.invalid", "sample-vc02.example.invalid", 443, "Site B Prod", "Prod"),
    ]
    for kind, name, url, host, port, pod_name, env in comps:
        c.execute(
            """INSERT INTO monitored_components(
                 kind,name,url,host,port,pod,env,username,secret,enabled,created_utc,updated_utc,updated_by,
                 credential_set_id,pod_found,pod_found_id,env_src,last_test_utc,last_test_ok,last_test_note)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (kind, name, url, host, port, pod_name, env, r"DEMO\svc-nova-ro", None, 1, NOW_MS, NOW_MS, "demo-seed",
             sid, 1, pod_name.lower().replace(" ", "-"), "user", NOW_MS, 1, "Demo seed (sample host)"),
        )
    for p in PODS:
        c.execute(
            """INSERT INTO federation_pods(pod_id,name,site_id,site_name,env,via_host,credential_set_id,seen_utc)
               VALUES (?,?,?,?,?,?,?,?)""",
            (p["podId"], p["podName"], p["siteKey"], p["podName"], p.get("env") or "Prod",
             "sample-cs01.example.invalid", sid, NOW_MS),
        )
    # Connection Servers discovered under each pod (Settings › Horizon environments).
    c.execute("DELETE FROM federation_cs")
    c.execute("DELETE FROM pod_collectors")
    cs_hosts = {
        "p1": ["sample-cs01.example.invalid", "sample-cs02.example.invalid"],
        "p3": ["sample-lab-cs01.example.invalid"],
    }
    for pid, hosts in cs_hosts.items():
        for host in hosts:
            c.execute(
                "INSERT INTO federation_cs(pod_id,name,address,seen_utc) VALUES (?,?,?,?)",
                (pid, host.split(".")[0], host, NOW_MS),
            )
        c.execute(
            """INSERT INTO pod_collectors(pod,primary_host,pinned,inventory_s,monitor_s,secondary_s,failover_n,updated_utc,updated_by)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (pid, hosts[0], 0, 300, 300, 300, 2, NOW_MS, "demo-seed"),
        )


def seed_view_cache(c):
    payloads = {
        f"/api/reach/infrastructure?|{IDENT}": build_infra(),
        f"/api/reach/capacity?|{IDENT}": build_capacity(),
        f"/api/reach/clients?|{IDENT}": build_clients(),
        f"/api/reach/global-sessions?|{IDENT}": build_global(),
        "/api/reach/uag|shared": build_uag(),
        # Also seed without identity suffix for peek / cold paths
        "/api/reach/infrastructure?|demo": build_infra(),
        "/api/reach/capacity?|demo": build_capacity(),
        "/api/reach/clients?|demo": build_clients(),
        "/api/reach/global-sessions?|demo": build_global(),
    }
    # Match whatever identity the running service will compute once CS + set exist
    host = "https://sample-cs01.example.invalid"
    for user in (r"demo\svc-nova-ro", r"DEMO\svc-nova-ro", "svc-nova-ro"):
        ident = f"{host}|{user}".lower()
        for path, body in (
            ("/api/reach/infrastructure", build_infra()),
            ("/api/reach/capacity", build_capacity()),
            ("/api/reach/clients", build_clients()),
            ("/api/reach/global-sessions", build_global()),
            ("/api/reach/status", build_infra()),
        ):
            payloads[f"{path}?|{ident}"] = body
    ts = time.time()
    for key, body in payloads.items():
        c.execute(
            "INSERT OR REPLACE INTO view_cache(key, body, updated) VALUES (?,?,?)",
            (key.lower(), dumps(body), ts),
        )


def seed_session_flow(c):
    clients = build_clients()
    c.execute("DELETE FROM session_flow_snapshots")
    # 24 points over last 2 hours (5 min)
    base = NOW_MS - (NOW_MS % 300_000)
    for i in range(24):
        ts = base - (23 - i) * 300_000
        # gentle wave
        scale = 0.85 + 0.15 * ((i % 8) / 7)
        total = clients["total"]
        scaled_total = mix(
            int(total["sessions"] * scale),
            int(next(s["count"] for s in total["states"] if s["key"] == "CONNECTED") * scale),
            int(next(s["count"] for s in total["states"] if s["key"] == "DISCONNECTED") * scale),
            int(next(s["count"] for s in total["states"] if s["key"] == "IDLE") * scale),
        )
        body = {
            "ts": ts,
            "total": scaled_total,
            "pods": [
                {
                    **p,
                    "mix": mix(
                        int(p["mix"]["sessions"] * scale),
                        int(next(s["count"] for s in p["mix"]["states"] if s["key"] == "CONNECTED") * scale),
                        int(next(s["count"] for s in p["mix"]["states"] if s["key"] == "DISCONNECTED") * scale),
                        int(next(s["count"] for s in p["mix"]["states"] if s["key"] == "IDLE") * scale),
                    ),
                }
                for p in clients["pods"]
            ],
        }
        c.execute(
            "INSERT INTO session_flow_snapshots(ts_utc,sessions,pod_count,body) VALUES (?,?,?,?)",
            (ts, body["total"]["sessions"], len(body["pods"]), dumps(body)),
        )


def seed_metrics(c):
    c.execute("DELETE FROM metric_samples")
    c.execute("DELETE FROM metric_hourly")
    # Activity chart uses 5-min samples under pod:<id>:sessions (and estate for reports).
    now = NOW_MS - (NOW_MS % 300_000)
    for i in range(48):  # last 4 hours
        t = now - (47 - i) * 300_000
        wave = 0.88 + 0.12 * ((i % 10) / 9)
        for pid, base in (("p1", 1842), ("p2", 1310), ("p3", 402), ("p4", 377)):
            val = int(base * wave)
            c.execute(
                "INSERT INTO metric_samples(series,ts_utc,value) VALUES (?,?,?)",
                (f"pod:{pid}:sessions", t, val),
            )
            c.execute(
                "INSERT INTO metric_samples(series,ts_utc,value) VALUES (?,?,?)",
                (f"pod:{pid}:alarms", t, (1 if pid == "p3" else 0) + (i % 7 == 0)),
            )
        total = int(3931 * wave)
        c.execute("INSERT INTO metric_samples(series,ts_utc,value) VALUES (?,?,?)", ("estate:sessions", t, total))
        c.execute("INSERT INTO metric_samples(series,ts_utc,value) VALUES (?,?,?)", ("estate:alarms", t, 3 + (i % 5)))
    hour = NOW_MS - (NOW_MS % 3_600_000)
    for h in range(48):
        t = hour - (47 - h) * 3_600_000
        val = 2800 + (h % 12) * 80
        c.execute(
            "INSERT INTO metric_hourly(series,hour_utc,avg,min,max,n) VALUES (?,?,?,?,?,?)",
            ("estate:sessions", t, val, val - 100, val + 120, 12),
        )
        c.execute(
            "INSERT INTO metric_hourly(series,hour_utc,avg,min,max,n) VALUES (?,?,?,?,?,?)",
            ("estate:alarms", t, 3 + (h % 5), 1, 8, 12),
        )
        for pid, base in (("p1", 1842), ("p2", 1310), ("p3", 402), ("p4", 377)):
            v = base + (h % 8) * 10
            c.execute(
                "INSERT INTO metric_hourly(series,hour_utc,avg,min,max,n) VALUES (?,?,?,?,?,?)",
                (f"pod:{pid}:sessions", t, v, v - 40, v + 50, 12),
            )


def seed_alarms(c):
    c.execute("DELETE FROM alarms")
    rows = [
        ("uag:sample-uag03:blast", "infra", "p3", "Site A Lab", "infra", "gateway", "sample-uag03",
         "sample-uag03.example.invalid", "uag.service.down", "down", "Blast edge service down"),
        ("pool:LAB-Agents:free", "pools", "p3", "Site A Lab", "capacity", "pool", "LAB-Agents",
         "LAB-Agents", "pool.free.low", "warn", "Only 12 free desktops remain"),
        ("cs:sample-lab-cs01:cert", "infra", "p3", "Site A Lab", "infra", "connection-server", "sample-lab-cs01",
         "sample-lab-cs01.example.invalid", "cs.cert.expiring", "warn", "Certificate expires in 14 days"),
        ("saml:sample-idp:meta", "infra", "p2", "Site B Prod", "infra", "saml", "sample-idp",
         "sample-idp", "saml.meta.expiring", "warn", "SAML metadata expires in 12 days"),
        ("vm:VDI-W11-BAD01:agent", "pools", "p3", "Site A Lab", "capacity", "machine", "VDI-W11-BAD01",
         "VDI-W11-BAD01", "agent.unreachable", "down", "Agent unreachable"),
    ]
    for i, (key, scope, pod_id, pod_name, cat, okind, oid, oname, code, level, msg) in enumerate(rows):
        c.execute(
            """INSERT INTO alarms(
                 alarm_key,scope,pod_id,pod_name,category,object_kind,object_id,object_name,code,level,peak_level,
                 message,first_seen_utc,last_seen_utc,cleared_utc,seen_count,ack_by,ack_utc,ack_note)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,?,?,NULL,NULL)""",
            (key, scope, pod_id, pod_name, cat, okind, oid, oname, code, level, level, msg,
             NOW_MS - (i + 1) * 600_000, NOW_MS - i * 60_000, 1 + i, None if i else "admin"),
        )


def has_real_config(c) -> bool:
    """The seed deletes components and credential sets, so anything it did not write itself must stop it."""
    return any(c.execute(f"SELECT COUNT(*) FROM {t} WHERE updated_by IS NOT 'demo-seed'").fetchone()[0]
               for t in ("monitored_components", "credential_sets"))


def main():
    if not os.environ.get("HHD_DEMO_DB") or not DB.is_file():
        print("Set HHD_DEMO_DB to an existing demo database.", file=sys.stderr)
        return 2
    # Allow importing hhd from the repo or the installed release
    backend = Path(__file__).resolve().parents[2] / "backend"
    if (backend / "hhd").is_dir():
        sys.path.insert(0, str(backend))
    with connect() as c:
        if has_real_config(c):
            print("This database holds real components or credential sets. Nothing was changed.", file=sys.stderr)
            return 3
        seed_envs(c)
        seed_components(c)
        seed_view_cache(c)
        seed_session_flow(c)
        seed_metrics(c)
        seed_alarms(c)
        c.commit()
    print(f"seeded ok db={DB}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
