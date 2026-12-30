"""About › Updates: list installers, compare versions, apply via scheduled task (SYSTEM).

Same pattern as Settings › Certificate: the Hub service cannot elevate, so it stages a request under
<DataDir>\\updates\\requests and starts the "<service> Update" task, which runs
deploy\\Apply-NovaHubUpdate.ps1 -FromRequest.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import urllib.error
import urllib.request
import uuid

SETUP_RE = re.compile(r"^NovaHub-Setup-(\d+\.\d+\.\d+)\.exe$", re.I)
VER_RE = re.compile(r"^v?(\d+\.\d+\.\d+)$", re.I)
MAX_DOWNLOAD = 120 * 1024 * 1024


def _now():
    return dt.datetime.now(dt.timezone.utc)


def parse_ver(s: str):
    m = VER_RE.match((s or "").strip())
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split("."))


def ver_str(t) -> str:
    return ".".join(str(x) for x in t) if t else ""


def cmp_ver(a, b) -> int:
    if a is None and b is None:
        return 0
    if a is None:
        return -1
    if b is None:
        return 1
    return (a > b) - (a < b)


def paths(ctx, env=None):
    env = os.environ if env is None else env
    data_root = os.path.dirname(os.path.normpath(ctx.hosting.data_dir or "")) or "."
    root = os.path.join(data_root, "updates")
    return {
        "dir": root,
        "requests": os.path.join(root, "requests"),
        "staging": os.path.join(root, "staging"),
        "service": env.get("HHD_SERVICE_NAME") or "NovaHub",
        "install_dir": env.get("HHD_INSTALL_DIR") or r"C:\Program Files\Nova Hub",
    }


def task_name(service: str) -> str:
    return f"{service} Update"


def _cfg_get(ctx, key: str, default: str = "") -> str:
    cfg = getattr(ctx, "cfg", None)
    if cfg is not None and hasattr(cfg, "get"):
        v = cfg.get(key)
        if v is not None and str(v).strip():
            return str(v).strip()
    return default


def package_dir(ctx) -> str:
    """Updates:PackageDir, else <InstallDir>\\packages. The update task runs as SYSTEM, so only administrators may write here."""
    return os.path.normpath(_cfg_get(ctx, "Updates:PackageDir") or os.path.join(paths(ctx)["install_dir"], "packages"))


def gitlab_api(ctx) -> str:
    """Empty (the default) means no remote version check."""
    return _cfg_get(ctx, "Updates:GitLabApi").rstrip("/")


def download_template(ctx) -> str:
    return _cfg_get(ctx, "Updates:DownloadUrl", "")


def list_local_packages(dir_path: str) -> list[dict]:
    out = []
    if not dir_path or not os.path.isdir(dir_path):
        return out
    try:
        names = os.listdir(dir_path)
    except OSError:
        return out
    for name in names:
        m = SETUP_RE.match(name)
        if not m:
            continue
        ver = parse_ver(m.group(1))
        if not ver:
            continue
        full = os.path.join(dir_path, name)
        try:
            st = os.stat(full)
        except OSError:
            continue
        out.append({
            "version": ver_str(ver),
            "versionTuple": ver,
            "fileName": name,
            "path": full,
            "sizeBytes": int(st.st_size),
            "source": "packageDir",
        })
    out.sort(key=lambda r: r["versionTuple"], reverse=True)
    return out


def fetch_gitlab_tags(api_base: str, token: str | None = None, limit: int = 20) -> list[dict]:
    url = f"{api_base}/repository/tags?per_page={int(limit)}"
    req = urllib.request.Request(url, headers={"User-Agent": "NovaHub-Updates/1"})
    if token:
        req.add_header("PRIVATE-TOKEN", token)
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError, OSError) as ex:
        return [{"error": str(ex)[:200]}]
    tags = []
    if not isinstance(data, list):
        return tags
    for row in data:
        name = str((row or {}).get("name") or "")
        ver = parse_ver(name)
        if not ver:
            continue
        commit = ((row.get("commit") or {}) if isinstance(row, dict) else {}).get("id") or ""
        tags.append({"version": ver_str(ver), "versionTuple": ver, "tag": name, "commit": str(commit)[:12], "source": "gitlab"})
    tags.sort(key=lambda r: r["versionTuple"], reverse=True)
    return tags


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().upper()


def read_sha_sums(dir_path: str) -> dict[str, str]:
    """Map filename -> SHA256 from SHA256SUMS.txt when present."""
    out = {}
    for name in ("SHA256SUMS.txt", "SHA256SUMS"):
        p = os.path.join(dir_path, name)
        if not os.path.isfile(p):
            continue
        try:
            text = open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        for line in text.splitlines():
            parts = line.split()
            if len(parts) >= 2 and re.fullmatch(r"[0-9A-Fa-f]{64}", parts[0]):
                out[os.path.basename(parts[-1].lstrip("*"))] = parts[0].upper()
    return out


def release_metadata(setup_path: str, version: str) -> tuple[dict | None, str | None]:
    """Read version-specific release metadata and require it to agree with the exact artifact sidecar."""
    directory = os.path.dirname(setup_path)
    name = os.path.basename(setup_path)
    release_path = os.path.join(directory, f"NovaHub-Release-{version}.json")
    sidecar_path = setup_path + ".sha256"
    try:
        with open(release_path, encoding="utf-8-sig") as f:
            release = json.load(f)
        with open(sidecar_path, encoding="ascii", errors="strict") as f:
            sidecar = f.read().split()
    except (OSError, UnicodeError, json.JSONDecodeError) as ex:
        return None, f"Trusted release metadata is missing or invalid for {name}: {ex}"[:300]
    if not isinstance(release, dict) or release.get("product") != "Nova Hub" or release.get("version") != version:
        return None, f"Release metadata does not identify Nova Hub {version}."
    artifacts = release.get("artifacts")
    if not isinstance(artifacts, list):
        return None, "Release metadata has no artifact list."
    matches = [x for x in artifacts if isinstance(x, dict) and x.get("fileName") == name]
    if len(matches) != 1:
        return None, f"Release metadata does not contain exactly one entry for {name}."
    expected = str(matches[0].get("sha256") or "").upper()
    if not re.fullmatch(r"[0-9A-F]{64}", expected) or not sidecar or sidecar[0].upper() != expected \
            or (len(sidecar) > 1 and os.path.basename(sidecar[-1].lstrip("*")) != name):
        return None, f"Release metadata and SHA-256 sidecar do not agree for {name}."
    try:
        size = int(matches[0].get("sizeBytes"))
    except (TypeError, ValueError):
        return None, f"Release metadata size is invalid for {name}."
    if size <= 0 or os.path.getsize(setup_path) != size:
        return None, f"Release metadata size does not match {name}."
    return {"sha256": expected, "releasePath": release_path, "sidecarPath": sidecar_path}, None


def status_path(p) -> str:
    return os.path.join(p["requests"], "status.json")


def read_status(p) -> dict | None:
    sp = status_path(p)
    if not os.path.isfile(sp):
        return None
    try:
        return json.loads(open(sp, encoding="utf-8").read())
    except (OSError, json.JSONDecodeError):
        return None


def _schtasks(args, timeout=30):
    try:
        proc = subprocess.run(["schtasks.exe", *args], capture_output=True, text=True, timeout=timeout,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return proc.returncode, ((proc.stdout or "") + (proc.stderr or "")).strip()
    except (OSError, subprocess.TimeoutExpired) as ex:
        return 1, str(ex)[:300]


def task_exists(service: str) -> bool:
    return _schtasks(["/Query", "/TN", task_name(service)])[0] == 0


def run_task(service: str):
    code, out = _schtasks(["/Run", "/TN", task_name(service)])
    return None if code == 0 else (out or f"schtasks exit {code}")[:300]


def _configured_pods(ctx) -> list[str]:
    try:
        snap = getattr(ctx, "tree_snapshot", None)
        names = {str(p.get("podName") or "").strip() for p in (snap.pods() if snap is not None else [])}
    except Exception:
        return []
    return sorted((n for n in names if n), key=str.lower)


def about_payload(ctx) -> dict:
    from .branding import PRODUCT_DESCRIPTION, PRODUCT_NAME, REPO_URL
    from .context import COMMIT, VERSION
    return {
        "product": PRODUCT_NAME,
        "description": PRODUCT_DESCRIPTION,
        "version": VERSION,
        "commit": COMMIT,
        "repoUrl": REPO_URL,
        "team": "Platform Engineering",
        "org": "Nova Hub",
        "pods": _configured_pods(ctx),
        "areas": [
            {"id": "dashboard", "label": "Dashboard", "detail": "Estate overview and My dashboards"},
            {"id": "alarms", "label": "Alarms", "detail": "Infra / Pools scope, Act now queue, thresholds, Teams"},
            {"id": "infra", "label": "Infrastructure", "detail": "CS, UAG, vCenter, ESXi, datastores"},
            {"id": "environment", "label": "Environment", "detail": "Pods, pools, farms, machines, DEM, FSLogix"},
            {"id": "helpdesk", "label": "Help Desk", "detail": "User, session and machine (actions role-gated)"},
            {"id": "monitoring", "label": "Monitoring", "detail": "Environment health, maintenance windows, LoginVSI, rules"},
            {"id": "reports", "label": "Reports", "detail": "License, peak, capacity, Certificates & Licenses"},
        ],
    }


def check_updates(ctx) -> dict:
    from .context import COMMIT, VERSION
    package = package_dir(ctx)
    api = gitlab_api(ctx)
    dl = download_template(ctx)
    token = (_cfg_get(ctx, "Updates:GitLabToken", "") or os.environ.get("HHD_GITLAB_TOKEN") or "").strip() or None

    current = parse_ver(VERSION)
    local = list_local_packages(package)
    sums = read_sha_sums(package)
    for row in local:
        row["sha256Expected"] = sums.get(row["fileName"])

    tags = fetch_gitlab_tags(api, token) if api.lower().startswith("https://") else []
    tag_err = None
    if tags and "error" in tags[0]:
        tag_err = tags[0]["error"]
        tags = []

    newest_local = local[0] if local else None
    newest_tag = tags[0] if tags else None
    candidates = []
    if newest_local:
        candidates.append(newest_local)
    if newest_tag and (not newest_local or cmp_ver(newest_tag["versionTuple"], newest_local["versionTuple"]) > 0):
        candidates.append({**newest_tag, "fileName": None, "path": None, "downloadable": bool(dl)})

    available = None
    for c in sorted(candidates, key=lambda r: r["versionTuple"], reverse=True):
        if cmp_ver(c["versionTuple"], current) > 0:
            available = {k: v for k, v in c.items() if k != "versionTuple"}
            available["newer"] = True
            break

    p = paths(ctx)
    return {
        "current": {"version": VERSION, "commit": COMMIT},
        "packageDir": package,
        "packageDirExists": os.path.isdir(package),
        "local": [{k: v for k, v in r.items() if k != "versionTuple"} for r in local[:12]],
        "gitlabTags": [{k: v for k, v in r.items() if k != "versionTuple"} for r in tags[:12]],
        "gitlabError": tag_err,
        "available": available,
        "downloadConfigured": bool(dl),
        "taskRegistered": task_exists(p["service"]),
        "lastApply": read_status(p),
        "repoUrl": "",
    }


def _resolve_setup(version: str, package: str, staging: str, dl_tmpl: str) -> tuple[str | None, str | None]:
    """Return (setup_exe_path, error)."""
    ver = parse_ver(version)
    if not ver:
        return None, "Version must look like 1.0.0."
    name = f"NovaHub-Setup-{ver_str(ver)}.exe"
    local = os.path.join(package, name)
    if os.path.isfile(local):
        return local, None
    if not dl_tmpl:
        return None, f"{name} was not found in {package}. Copy the installer there, or set Updates:DownloadUrl."
    url = dl_tmpl.replace("{version}", ver_str(ver)).replace("{file}", name)
    if not url.lower().startswith("https://"):
        return None, "Updates:DownloadUrl must be https."
    os.makedirs(staging, exist_ok=True)
    dest = os.path.join(staging, name)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "NovaHub-Updates/1"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            total = 0
            with open(dest, "wb") as out:
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_DOWNLOAD:
                        raise OSError("Installer larger than 120 MB.")
                    out.write(chunk)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as ex:
        try:
            os.remove(dest)
        except OSError:
            pass
        return None, f"Download failed: {ex}"[:300]
    return dest, None


def submit_apply(ctx, version: str, actor: str) -> tuple[dict | None, str | None, int]:
    p = paths(ctx)
    if not task_exists(p["service"]):
        return None, f"The scheduled task '{task_name(p['service'])}' is missing. Run deploy\\Register-NovaHubUpdateTask.ps1 elevated, or upgrade with an installer that registers it.", 409
    package = package_dir(ctx)
    dl = download_template(ctx)
    setup, err = _resolve_setup(version, package, p["staging"], dl)
    if err:
        return None, err, 400
    try:
        in_package = os.path.commonpath((os.path.realpath(setup), os.path.realpath(package))) == os.path.realpath(package)
    except ValueError:
        in_package = False
    if not in_package:
        try:
            os.remove(setup)
        except OSError:
            pass
        return None, "Downloaded installers cannot be applied automatically until Authenticode verification is enabled. Publish the installer and its release metadata in Updates:PackageDir.", 409
    metadata, meta_error = release_metadata(setup, ver_str(parse_ver(version)))
    if meta_error or metadata is None:
        return None, meta_error or "Trusted release metadata is required.", 400
    got = sha256_file(setup)
    if got != metadata["sha256"]:
        return None, f"SHA-256 mismatch for {os.path.basename(setup)}.", 400

    os.makedirs(p["requests"], exist_ok=True)
    req_id = str(uuid.uuid4())
    req = {
        "id": req_id,
        "version": version,
        "fileName": os.path.basename(setup),
        "sha256": got,
        "actor": actor,
        "requestedAt": _now().isoformat(),
    }
    req_path = os.path.join(p["requests"], "request.json")
    with open(req_path, "w", encoding="utf-8") as f:
        json.dump(req, f, indent=2)
    st = {"state": "requested", "id": req_id, "version": version, "updatedAt": _now().isoformat(), "message": "Update requested."}
    with open(status_path(p), "w", encoding="utf-8") as f:
        json.dump(st, f, indent=2)
    e = run_task(p["service"])
    if e:
        st.update(state="failed", message=f"The update task didn't start: {e}", updatedAt=_now().isoformat())
        with open(status_path(p), "w", encoding="utf-8") as f:
            json.dump(st, f, indent=2)
        return None, st["message"], 500
    return st, None, 200
