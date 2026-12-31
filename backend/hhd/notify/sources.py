"""Where each Monitoring component's health comes from, generated from the code itself so How it works stays in sync.

For every rule key this lists the collector functions (module, file, line range and a GitLab link at the running commit),
the exact read-only Horizon REST calls (taken from the collectors' own path constants), the PowerShell cmdlets the AD probe
runs (parsed from the script block), the scoring functions with a short excerpt, and the last raw output the poll kept.
Nothing here holds a secret: raw output is passed through redact() before it leaves the server."""
from __future__ import annotations

import inspect
import os
import re
from functools import lru_cache
from pathlib import Path

from ..reach import capacity as CAP
from ..reach import engine as ENG
from ..reach import infra as INF
from ..monitoring import svcaccounts as SVC
from ..horizon import client as HC
from . import rules as R
from . import monitoring as Monitoring

DEFAULT_REPO = ""
BACKEND = Path(__file__).resolve().parents[2]          # .../backend
REPO_ROOT = BACKEND.parent
AD_SCRIPT = BACKEND / "collectors" / "AdProbe.ps1"
EXCERPT_LINES = 40

_SECTION = {d[0]: d for d in INF.SECTIONS}


def _paths(lst):
    return list(lst)


# Each entry: collectors (callables), requests [(label, [paths tried in order])], scoring (callables), ps (AdProbe op) or None.
def registry():
    poll = [ENG.ReachAlarmEngine.poll_status_page, HC.ClientBase.login]
    infra = [INF.ReachInfraService.build_pod, INF.ReachInfraService.first]
    nodes_score = [R.explain, R.node_rows, R._checks, R._score_group]
    sec = lambda k: (_SECTION[k][1], _paths(_SECTION[k][2]))  # noqa: E731
    return {
        "cs": {"collectors": poll + infra + [INF.ReachInfraService.parse_cs], "requests": [sec(INF.K_CS)],
               "scoring": nodes_score + [R.primary_accepting]},
        "uag": {"collectors": poll + infra + [INF.ReachInfraService.parse_gateway], "requests": [sec(INF.K_GW)],
                "scoring": nodes_score + [R.primary_accepting]},
        "vcenter": {"collectors": poll + infra + [INF.ReachInfraService.parse_vc], "requests": [sec(INF.K_VC)], "scoring": nodes_score},
        "esxi": {"collectors": poll + infra + [INF.ReachInfraService._esxi, INF.ReachInfraService.parse_esxi],
                 "requests": [sec(INF.K_VC), sec(INF.K_ESX)], "scoring": nodes_score},
        "ad": {"collectors": poll + infra + [INF.ReachInfraService.parse_ad], "requests": [sec(INF.K_AD)], "scoring": nodes_score},
        "rds": {"collectors": poll + [CAP.ReachCapacityService.build_pod, CAP.read_farm],
                "requests": [("Farms", _paths(CAP.FARM_PATHS)), ("RDS servers", _paths(CAP.RDS_PATHS)), ("RDS metrics", _paths(CAP.RDS_METRIC_PATHS))],
                "scoring": [R.explain, R._farm_rows, R.merge_farms, R._score_group]},
        "pool": {"collectors": poll + [CAP.ReachCapacityService.build_pod, CAP.read_pool],
                 "requests": [("Desktop pools", _paths(CAP.POOL_PATHS)), ("Pool metrics", _paths(CAP.POOL_METRIC_PATHS)), ("Machines", [CAP.MACHINES_PATH])],
                 "scoring": [R.explain, R._explain_pool, R.pool_vars, R._score_group]},
        "truesso": {"collectors": poll + infra + [INF.ReachInfraService.parse_saml, INF.ReachInfraService.parse_truesso],
                    "requests": [sec(INF.K_SAML), sec(INF.K_TSSO)], "scoring": [R.explain, R.node_rows, R._cover_all, R._checks, R._score_group]},
        "eventdb": {"collectors": poll + infra + [INF.ReachInfraService.parse_eventsdb], "requests": [sec(INF.K_EVDB)], "scoring": nodes_score},
        "cert": {"collectors": poll + infra + [INF.ReachInfraService.parse_cs, INF.ReachInfraService.parse_gateway, INF.ReachInfraService.parse_vc],
                 "requests": [sec(INF.K_CS), sec(INF.K_GW), sec(INF.K_VC)], "scoring": [R.explain, R.node_rows, R.cert_level, R._cover_all, R._score_group]},
        "svcacct": {"collectors": [SVC.ServiceAccountMonitor.refresh, SVC.evaluate], "requests": [], "ps": "svcaccounts",
                    "scoring": [R.explain, R.node_rows, R._checks, R._score_group]},
    }


@lru_cache(maxsize=1)
def commit():
    """The running commit: HHD_COMMIT, else the repo's .git (read directly, no subprocess), else None."""
    env = (os.environ.get("HHD_COMMIT") or "").strip()
    if re.fullmatch(r"[0-9a-f]{7,40}", env):
        return env
    g = REPO_ROOT / ".git"
    try:
        if g.is_file():  # worktree: "gitdir: <path>"
            g = Path(g.read_text(encoding="utf-8").split(":", 1)[1].strip())
        head = (g / "HEAD").read_text(encoding="utf-8").strip()
        if not head.startswith("ref:"):
            return head if re.fullmatch(r"[0-9a-f]{40}", head) else None
        ref = head.split(":", 1)[1].strip()
        common = g
        if (g / "commondir").is_file():
            common = (g / (g / "commondir").read_text(encoding="utf-8").strip()).resolve()
        for base in (g, common):
            f = base / ref
            if f.is_file():
                return f.read_text(encoding="utf-8").strip()
            pk = base / "packed-refs"
            if pk.is_file():
                for line in pk.read_text(encoding="utf-8").splitlines():
                    if line.endswith(" " + ref):
                        return line.split(" ", 1)[0]
    except (OSError, IndexError):
        return None
    return None


def repo_url(cfg=None):
    u = ""
    if cfg is not None:
        try:
            u = cfg.get("HelpDesk:SourceRepoUrl") or ""
        except Exception:  # noqa: BLE001
            u = ""
    return (u or DEFAULT_REPO).rstrip("/")


def _rel(path):
    try:
        return Path(path).resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return Path(path).name


def link(rel, a=None, b=None, cfg=None):
    ref = commit() or "HEAD"
    anchor = f"#L{a}-{b}" if a and b else ""
    return f"{repo_url(cfg)}/-/blob/{ref}/{rel}{anchor}"


def describe(fn, cfg=None, excerpt=False):
    f = inspect.unwrap(fn)
    src, start = inspect.getsourcelines(f)
    rel = _rel(inspect.getsourcefile(f))
    end = start + len(src) - 1
    q = getattr(f, "__qualname__", f.__name__)
    doc = (inspect.getdoc(f) or "").split("\n\n")[0].replace("\n", " ")
    out = {"file": rel, "function": q, "lines": [start, end], "url": link(rel, start, end, cfg), "about": doc[:240] or None}
    if excerpt:
        body = "".join(src[:EXCERPT_LINES]).rstrip()
        out["excerpt"] = body + ("\n    ..." if len(src) > EXCERPT_LINES else "")
    return out


CMDLET = re.compile(r"\b(?:Get|Set|New|Remove|Select|Where|ForEach|ConvertTo|ConvertFrom|Invoke|Test|Import|Out|Write)-[A-Z][A-Za-z]+\b")
DOTNET = re.compile(r"\[(System\.DirectoryServices[\w.]*)\]|New-Object\s+([\w.]*DirectoryServices[\w.]*)")


def ps_block(op, cfg=None):
    """The AdProbe.ps1 'op' block: line range, link, cmdlets and LDAP helper calls it uses (parsed, so it tracks the script)."""
    try:
        lines = AD_SCRIPT.read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return None
    start = next((i for i, x in enumerate(lines) if x.strip().startswith(f"'{op}'")), None)
    if start is None:
        return None
    depth, end = 0, start
    for i in range(start, len(lines)):
        depth += lines[i].count("{") - lines[i].count("}")
        if depth <= 0 and i > start:
            end = i
            break
    block = "\n".join(lines[start:end + 1])
    whole = "\n".join(lines)
    helpers = sorted({h for h in re.findall(r"\b(Open-Ldap|Search|RootDse|Attrs|Esc)\b", block + "\nOpen-Ldap")})
    dotnet = sorted({a or b for a, b in DOTNET.findall(whole)})
    rel = _rel(AD_SCRIPT)
    return {"file": rel, "op": op, "lines": [start + 1, end + 1], "url": link(rel, start + 1, end + 1, cfg),
            "cmdlets": sorted(set(CMDLET.findall(block)) | {"ConvertTo-Json"}), "helpers": helpers, "dotnet": dotnet,
            "excerpt": "\n".join(lines[start:min(end + 1, start + EXCERPT_LINES)])}


SECRET_KEY = re.compile(r"pass|secret|token|cookie|authori|api[-_]?key|bearer|webhook|sid$|objectsid", re.I)
SECRET_VAL = re.compile(r"(?i)(bearer\s+)[\w\-.~+/]+=*|(https?://[^\s\"']*webhook[^\s\"']*)")


def redact(x):
    """Masks any value under a secret-looking key and any bearer token or webhook URL inside strings."""
    if isinstance(x, dict):
        return {k: ("[redacted]" if SECRET_KEY.search(str(k)) else redact(v)) for k, v in x.items()}
    if isinstance(x, list):
        return [redact(v) for v in x]
    if isinstance(x, str):
        return SECRET_VAL.sub(lambda m: (m.group(1) + "[redacted]") if m.group(1) else "[redacted URL]", x)
    return x


def raw_for(rule_key, rule, data):
    """The part of a poll-log raw record (compact_pods) that this rule reads."""
    if not data:
        return None
    sec = Monitoring.NODE_SECTION.get(rule_key) if rule_key != "svcacct" else None
    out = []
    for p in data.get("pods") or []:
        if rule_key == "rds":
            part = {"farms": p.get("farms") or []}
        elif rule_key == "pool":
            part = {"pools": p.get("pools") or []}
        elif sec:
            part = {"sections": [s for s in p.get("sections") or [] if s.get("kind") == sec]}
        else:
            part = {}
        out.append({"server": p.get("server"), "pod": p.get("pod"), **part})
    return redact({"pods": out, "failed": data.get("failed") or []})


def for_rule(rule_key, rule, cfg=None, latest=None):
    reg = registry().get(rule_key)
    if reg is None:
        return None
    collectors = [describe(f, cfg) for f in reg["collectors"]]
    scoring = [describe(f, cfg, excerpt=(i == 0 or f in (R._checks, R._explain_pool, R._farm_rows))) for i, f in enumerate(reg["scoring"])]
    reqs = [{"what": label, "method": "GET", "path": paths[0], "fallbacks": paths[1:]} for label, paths in reg["requests"]]
    ps = ps_block(reg["ps"], cfg) if reg.get("ps") else None
    cred = (rule.get("source") or {}).get("credential")
    auth = (["POST /rest/login (Horizon REST sign-in, read-only service account)", "POST /rest/logout"] if cred == "horizon" else [])
    raw = None
    if latest:
        raw = {"pollId": latest.get("id"), "atUnix": latest.get("atUnix"), "source": latest.get("source"),
               "data": (raw_for(rule_key, rule, latest.get("data")) if rule_key != "svcacct" else redact(latest.get("svc")))}
    return {"commit": commit(), "repo": repo_url(cfg), "collectors": collectors, "requests": reqs, "auth": auth, "powershell": ps,
            "scoring": scoring, "rulesFile": "backend/hhd/notify/monitoring_rules.json", "rulesUrl": link("backend/hhd/notify/monitoring_rules.json", cfg=cfg),
            "lastRaw": raw}
