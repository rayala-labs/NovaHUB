"""Profile share settings, browsing, DEM/FSLogix probes, FSLogix redirections, SMB open-file diagnosis and housekeeping.
Everything here only reads the shares; nothing is moved, closed or deleted."""
from __future__ import annotations

import datetime as dt
import json
import ntpath
import os
import re
import time
import xml.etree.ElementTree as ET

from . import pwsh

UNC_ROOT = re.compile(r'^\\\\[^\\/:*?"<>|\r\n]+\\[^\\/:*?"<>|\r\n]+(?:\\[^\\/:*?"<>|\r\n]+)*$')
ALLOWED_KEYS = ["fsLogixContainerRoots", "fsLogixFolderPattern", "fsLogixSharedLogRoot", "demProfileShareRoots", "demProfileFolderPattern",
                "demSharedLogSubdir", "demConfigRoot", "demConfigAppsSubdir", "demConfigFlexSubdir", "fsLogixConfigRoot",
                "fsLogixConfigAppRulesSubdir", "fsLogixConfigRedirectionSubdir"]
ARRAY_KEYS = {"fsLogixContainerRoots", "demProfileShareRoots"}
_DEFAULTS = [
    ("fsLogixContainerRoots", "ShareRoots:FsLogixContainers", ""),
    ("fsLogixFolderPattern", "ShareRoots:FsLogixFolderPattern", "{username}"),
    ("fsLogixSharedLogRoot", "ShareRoots:FsLogixSharedLogRoot", ""),
    ("demProfileShareRoots", "ShareRoots:DemProfiles", ""),
    ("demProfileFolderPattern", "ShareRoots:DemProfileFolderPattern", "{username}"),
    ("demSharedLogSubdir", "ShareRoots:DemSharedLogSubdir", "Logs"),
    ("demConfigRoot", "ShareRoots:DemConfig", ""),
    ("demConfigAppsSubdir", "ShareRoots:DemAppsSubdir", "general"),
    ("demConfigFlexSubdir", "ShareRoots:DemFlexSubdir", "FlexRepository"),
    ("fsLogixConfigRoot", "ShareRoots:FsLogixConfig", ""),
    ("fsLogixConfigAppRulesSubdir", "ShareRoots:FsLogixAppRulesSubdir", "AppRules"),
    ("fsLogixConfigRedirectionSubdir", "ShareRoots:FsLogixRedirectionSubdir", "Redirection"),
]
SYSTEM_FOLDERS = {s.lower() for s in ("$RECYCLE.BIN", "System Volume Information", "DfsrPrivate", "~snapshot", ".snapshot", ".zfs", ".DS_Store", "lost+found")}
SID_ONLY = re.compile(r"^S-1-5-\d+(?:-\d+)+$", re.I)
SAM_SID = re.compile(r"^(?P<sam>.+?)_(?P<sid>S-1-5-\d+(?:-\d+)+)$", re.I)
SID_SAM = re.compile(r"^(?P<sid>S-1-5-\d+(?:-\d+)+)_(?P<sam>.+)$", re.I)
STAGED = re.compile(r"^(?P<base>.+?)__STAGED-(?P<stamp>\d{8}T\d{6}Z)$", re.I)

def screenconnect_url_ok(u):
    """A usable ScreenConnect base URL: https, with a host that isn't example.com / *.example.* / empty."""
    m = re.match(r"^https://([^/:?#]+)", (u or "").strip(), re.I)
    if not m:
        return False
    h = m.group(1).lower()
    return not (h == "example.com" or h.endswith(".example.com") or h.startswith("example.") or ".example." in h or h.endswith(".invalid"))


SC_DEFAULT_GROUP = "All Machines"
SC_GROUP_RE = re.compile(r"^[\w .&()'-]{1,80}$")


def screenconnect_group_ok(g):
    """A ScreenConnect session group name for the machine-name link (letters, digits, space and . & ( ) ' - _)."""
    return isinstance(g, str) and bool(SC_GROUP_RE.match(g.strip()))


def join(a, *p):
    return ntpath.join(a, *p) if _native() or str(a).startswith("\\\\") else os.path.join(a, *p)


def _inside(child, parent):
    if _native():
        return True
    c, b = os.path.realpath(child), os.path.realpath(parent)
    return c == b or c.startswith(b + os.sep)

# Rocky: root mounts each SMB share read-only at <mount root>/<server>/<share> (lower case). UNC settings stay as they are.
DEFAULT_MOUNT_ROOT = "/mnt/nova-hub"
MOUNT_CHECK_S = 5.0
_UNC_PART = re.compile(r'^[^\\/:*?"<>|\r\n\0]+$')


def mount_root():
    return os.environ.get("HHD_SHARE_MOUNT_ROOT") or DEFAULT_MOUNT_ROOT


def _native():
    return os.name == "nt"


def _ismount(path):
    return os.path.ismount(path)


def _bounded(fn, timeout=MOUNT_CHECK_S):
    """Run a filesystem check in a daemon thread so a dead CIFS server cannot hang the request."""
    import threading
    box = {}

    def run():
        try:
            box["v"] = fn()
        except OSError:
            box["v"] = False
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(timeout)
    return box.get("v", False)


def to_local(path):
    """UNC path -> local path. Windows: unchanged. Rocky: inside the mount root only, and only when the share is mounted; else None."""
    if _native() or not path:
        return path or None
    s = str(path).strip()
    base = os.path.realpath(mount_root())
    if s.startswith("\\\\"):
        parts = [p for p in s[2:].split("\\") if p != ""]
        if len(parts) < 2 or any(p in (".", "..") or not _UNC_PART.match(p) for p in parts):
            return None
        share_dir = os.path.join(base, parts[0].lower(), parts[1].lower())
        local = os.path.join(share_dir, *parts[2:])
    elif os.path.isabs(s) and os.path.realpath(s).startswith(base + os.sep):
        bits = os.path.relpath(os.path.realpath(s), base).split(os.sep)
        if len(bits) < 2:
            return None
        share_dir = os.path.join(base, bits[0], bits[1])
        local = s
    else:
        return None
    real = os.path.realpath(local)
    if real != share_dir and not real.startswith(share_dir + os.sep):
        return None
    if not _bounded(lambda: _ismount(share_dir)):
        return None
    return real


def to_unc(local):
    """Local path under the mount root -> \\\\server\\share\\... for display. Windows: unchanged."""
    if _native() or not local:
        return local
    base = os.path.realpath(mount_root())
    p = os.path.realpath(local)
    if not p.startswith(base + os.sep):
        return local
    bits = os.path.relpath(p, base).split(os.sep)
    return "\\\\" + "\\".join(bits)


_MOUNTS_TTL_S = 30.0
_mounts_cache: dict = {}


def mounts_ready():
    """Rocky: at least one share is mounted under the mount root (bounded, cached 30 s so a dead server can't pile up probes)."""
    base = mount_root()
    hit = _mounts_cache.get(base)
    if hit and time.monotonic() - hit[0] < _MOUNTS_TTL_S:
        return hit[1]

    def scan():
        if not os.path.isdir(base):
            return False
        for server in os.scandir(base):
            if server.is_dir(follow_symlinks=False):
                for share in os.scandir(server.path):
                    if share.is_dir(follow_symlinks=False) and _ismount(share.path):
                        return True
        return False
    value = bool(_bounded(scan))
    _mounts_cache[base] = (time.monotonic(), value)
    return value


def mtime_local(ts):
    return dt.datetime.fromtimestamp(ts).astimezone().isoformat()


def mtime_utc(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).isoformat().replace("+00:00", "Z")


def _write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
    os.replace(tmp, path)


def _read_json(path):
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f)


class ShareSettings:
    """shares.json overlay (per server) on top of ShareRoots:* config; prefs.json for licensing and (dormant) ScreenConnect."""

    def __init__(self, ctx):
        self.ctx = ctx

    @property
    def shares_path(self):
        return join(self.ctx.app_data_dir, "shares.json")

    @property
    def prefs_path(self):
        return self.ctx.prefs_path

    def defaults(self):
        out = {}
        for key, cfg_key, fb in _DEFAULTS:
            v = self.ctx.cfg_str(cfg_key, fb)
            out[key] = [v] if key in ARRAY_KEYS else v
        return out

    def overlay(self):
        empty = {k: None for k in ALLOWED_KEYS}
        if not os.path.isfile(self.shares_path):
            return empty
        try:
            r = _read_json(self.shares_path)
        except (OSError, ValueError):
            return empty
        out = dict(empty)
        for k in ALLOWED_KEYS:
            v = r.get(k) if isinstance(r, dict) else None
            if k in ARRAY_KEYS:
                out[k] = [s for s in v if isinstance(s, str) and s.strip()] if isinstance(v, list) else None
            else:
                out[k] = v if isinstance(v, str) and v.strip() else None
        return out

    def effective(self):
        d, o = self.defaults(), self.overlay()
        return {k: o[k] if o[k] is not None else d[k] for k in ALLOWED_KEYS}

    @staticmethod
    def _path_ok(s):
        if UNC_ROOT.match(s):
            return True
        if _native():
            return os.path.isdir(s)
        base = os.path.realpath(mount_root())
        return os.path.isabs(s) and os.path.realpath(s).startswith(base + os.sep)

    @staticmethod
    def validate(root):
        errors = []
        for name, value in root.items():
            if name == "schema":
                continue
            if name not in ALLOWED_KEYS:
                errors.append(f"Unknown key '{name}'.")
                continue
            if name.endswith("Roots") or "Root" in name:
                if isinstance(value, list):
                    for item in value:
                        if not isinstance(item, str):
                            errors.append(f"{name} entries must be strings.")
                            continue
                        s = item.strip()
                        if s and not ShareSettings._path_ok(s):
                            errors.append(f"{name} value '{s}' must be a UNC path (\\\\server\\share\\...).")
                elif isinstance(value, str):
                    s = value.strip()
                    if s and not ShareSettings._path_ok(s):
                        errors.append(f"{name} value '{s}' must be a UNC path.")
        return errors

    def save(self, root):
        out = {"schema": 1}
        for k in ALLOWED_KEYS:
            v = root.get(k)
            if isinstance(v, list):
                out[k] = [s for s in v if isinstance(s, str) and s.strip()]
            elif isinstance(v, str):
                out[k] = v
        _write_json(self.shares_path, out)
        return out

    def reset(self):
        if os.path.isfile(self.shares_path):
            os.remove(self.shares_path)

    # ---- prefs.json
    def _prefs_doc(self):
        try:
            doc = _read_json(self.prefs_path) if os.path.isfile(self.prefs_path) else None
        except (OSError, ValueError):
            doc = None
        return doc if isinstance(doc, dict) else None

    def _prefs(self):
        doc = self._prefs_doc()
        if doc is None:
            return {}
        p = doc.get("prefs", doc)
        return p if isinstance(p, dict) else {}

    def _save_prefs(self, mutate):
        doc = self._prefs_doc() or {"schema": 1}
        prefs = doc.get("prefs") if isinstance(doc.get("prefs"), dict) else {}
        mutate(prefs)
        doc["prefs"] = prefs
        doc.setdefault("schema", 1)
        _write_json(self.prefs_path, doc)
        return prefs

    def screenconnect(self):
        enabled, base, group = self.ctx.screenconnect_enabled, self.ctx.screenconnect_base_url, SC_DEFAULT_GROUP
        sc = self._prefs().get("screenConnect")
        if isinstance(sc, dict):
            if isinstance(sc.get("enabled"), bool):
                enabled = sc["enabled"]
            u = sc.get("baseUrl")
            if isinstance(u, str) and u.strip():
                base = u.strip().rstrip("/")
            g = sc.get("group")
            if isinstance(g, str) and screenconnect_group_ok(g):
                group = g.strip()
        # Off unless enabled with a real https URL (empty or example.* is off).
        on = bool(getattr(self.ctx, "screenconnect_feature", False)) and bool(enabled) and screenconnect_url_ok(base)
        return {"enabled": on, "baseUrl": base if screenconnect_url_ok(base) else "", "group": group}

    def licensed_ccu(self):
        """Licensed concurrent users (Settings › General); None when not set. Horizon doesn't report the purchased quantity."""
        v = self._prefs().get("licensedCcu")
        return int(v) if isinstance(v, int) and not isinstance(v, bool) and v > 0 else None

    def save_licensed_ccu(self, value):
        def m(p):
            if value:
                p["licensedCcu"] = int(value)
            else:
                p.pop("licensedCcu", None)
        self._save_prefs(m)

    def save_screenconnect(self, enabled, base, group=SC_DEFAULT_GROUP):
        def m(p):
            p["screenConnect"] = {"enabled": enabled, "baseUrl": base, "group": group}
        self._save_prefs(m)


# ---------------------------------------------------------------- browse / probes
def _entry(section, path, st):
    return {"section": section, "name": os.path.basename(path), "path": to_unc(path), "length": st.st_size, "lastWrite": mtime_local(st.st_mtime)}


def browse_share(root, preferred_subdir):
    try:
        local = to_local(root)
        if not local or not os.path.isdir(local):
            return {"root": root, "ok": False, "error": "Root not reachable or does not exist from this host.", "entries": []}
        target = local
        if preferred_subdir and preferred_subdir.strip():
            cand = join(local, preferred_subdir)
            if os.path.isdir(cand) and _inside(cand, local):
                target = cand
        items = []
        with os.scandir(target) as it:
            for e in it:
                try:
                    st = e.stat()
                    isdir = e.is_dir()
                except OSError:
                    continue
                items.append((not isdir, e.name.lower(), {"name": e.name, "path": to_unc(join(target, e.name)), "isDirectory": isdir,
                                                           "length": None if isdir else st.st_size, "lastWrite": mtime_local(st.st_mtime)}))
        items.sort(key=lambda x: (x[0], x[1]))
        return {"root": root, "target": to_unc(target), "ok": True, "error": None, "entries": [x[2] for x in items[:500]]}
    except OSError as ex:
        return {"root": root, "ok": False, "error": str(ex), "entries": []}


def resolve_user_folder(roots, pattern, sam, sid):
    for root in roots:
        if not root or not root.strip():
            continue
        if "{sid}" in pattern.lower() and not (sid or "").strip():
            continue
        folder = re.sub(r"\{username\}", lambda _: sam, pattern, flags=re.I)
        folder = re.sub(r"\{usernameUpper\}", lambda _: sam.upper(), folder, flags=re.I)
        folder = re.sub(r"\{sid\}", lambda _: sid or "", folder, flags=re.I)
        local = to_local(root)
        if not local:
            continue
        full = join(local, folder)
        try:
            if os.path.isdir(full) and _inside(full, local):
                return full
        except OSError:
            pass
    return None


def probe(product, status, message, path, roots, entries, extra):
    return {"product": product, "status": status, "message": message, "path": path, "roots": roots, "entries": entries, "extra": extra}


def _files(d, pred, limit):
    out = []
    if not os.path.isdir(d):
        return out
    with os.scandir(d) as it:
        for e in it:
            if len(out) >= limit:
                break
            try:
                if not _native() and e.is_symlink():
                    continue
                if e.is_file() and pred(e.name):
                    out.append((join(d, e.name), e.stat()))
            except OSError:
                continue
    return out


def probe_dem_user(sam, sid, roots, pattern):
    if not roots:
        return probe("DEM", "NoRootsConfigured", "No DEM profile share roots configured.", None, roots, [], None)
    path = resolve_user_folder(roots, pattern, sam, sid)
    if path is None:
        return probe("DEM", "PathNotFound", f"No profile folder for {sam}.", None, roots, [], None)
    entries = []
    try:
        for sec in ("Archives", "Backups"):
            entries += [_entry(sec, p, st) for p, st in _files(join(path, sec), lambda n: n.lower().endswith(".zip"), 200)]
        entries += [_entry("Logs", p, st) for p, st in _files(join(path, "Logs"), lambda n: True, 100)]
        fpmc = []
        for dp, _dirs, fns in os.walk(path):
            for fn in fns:
                if fn.lower().endswith(".fpmc") and len(fpmc) < 200:
                    p = join(dp, fn)
                    try:
                        fpmc.append(_entry("Housekeeping", p, os.stat(p)))
                    except OSError:
                        pass
            if len(fpmc) >= 200:
                break
        archives = sum(1 for e in entries if "Archives" in json.dumps(e))
        shown = to_unc(path)
        return probe("DEM", "Ok", f"Profile at {shown}.", shown, roots, entries,
                     {"housekeeping": fpmc, "archiveCount": archives, "backupHint": "Archives are live copies; backups are rollback points."})
    except OSError as ex:
        return probe("DEM", "Error", str(ex), to_unc(path), roots, entries, None)


def vhd_locked(path):
    """True when another process holds the VHD open without sharing (Windows sharing/lock violation 32/33).
    None off Windows: a read-only CIFS mount cannot see the file server's share locks."""
    if not _native():
        return None
    try:
        with open(path, "rb"):
            return False
    except PermissionError as ex:
        return getattr(ex, "winerror", None) in (32, 33)
    except OSError as ex:
        return getattr(ex, "winerror", None) in (32, 33)


def read_sidecar_meta(vhd):
    root, _ = os.path.splitext(vhd)
    for cand in (vhd + ".meta", vhd + ".metadata", vhd + ".meta.tmp", root + ".meta", root + ".metadata"):
        try:
            if not os.path.isfile(cand) or os.path.getsize(cand) > 65536 or (not _native() and os.path.islink(cand)):
                continue
            raw = open(cand, "rb").read()
            text = raw.decode("utf-16-le", errors="ignore")
            if not text.strip() or "=" not in text:
                text = raw.decode("utf-8", errors="ignore")
            m = {}
            for line in re.split(r"[\r\n]+", text):
                i = line.find("=")
                if i <= 0:
                    continue
                k, v = line[:i].strip(), line[i + 1:].strip().strip("\0")
                if k and v:
                    m[k.lower()] = v
            if m:
                m["_sourcefile"] = os.path.basename(cand)
                return m
        except OSError:
            continue
    return {}


def probe_fslogix_user(sam, sid, roots, pattern, has_session=False):
    if not roots:
        return probe("FSLogix", "NoRootsConfigured", "No FSLogix container roots configured.", None, roots, [], None)
    path = resolve_user_folder(roots, pattern, sam, sid)
    if path is None and (sid or "").strip():
        for root in roots:
            try:
                local = to_local(root)
                if not local or not os.path.isdir(local):
                    continue
                with os.scandir(local) as it:
                    hit = next((join(local, e.name) for e in it if e.is_dir() and (sam.lower() in e.name.lower() or sid.lower() in e.name.lower())), None)
                if hit:
                    path = hit
                    break
            except OSError:
                pass
    if path is None:
        return probe("FSLogix", "PathNotFound", f"No container folder for {sam}.", None, roots, [], None)
    entries, locked, orphans = [], 0, 0
    try:
        vhds = sorted(_files(path, lambda n: n.lower().endswith((".vhdx", ".vhd")), 10_000), key=lambda x: -x[1].st_size)[:50]
        for p, st in vhds:
            is_locked = vhd_locked(p)
            if is_locked is None:
                cls = "LockUnknown"
            else:
                cls = "Idle" if not is_locked else "MountedActiveOrDisconnectedSession" if has_session else "OrphanedLock"
            locked += bool(is_locked)
            orphans += cls == "OrphanedLock"
            meta = read_sidecar_meta(p)
            text = {"OrphanedLock": "ORPHANED LOCK - no Horizon session flag for this user",
                    "MountedActiveOrDisconnectedSession": "Mounted (Horizon session present)",
                    "LockUnknown": "Lock state unknown"}.get(cls, "Mounted (in use)" if is_locked else "Not mounted")
            e = _entry("VHD", p, st)
            e.update({"isLocked": is_locked, "classification": cls, "isOrphan": cls == "OrphanedLock", "status": text,
                      "mountedOn": meta.get("mountedon") or meta.get("lastuser"), "lastUserSid": meta.get("lastusersid"), "metaSource": meta.get("_sourcefile")})
            entries.append(e)
        side = lambda n: n.lower().endswith((".lock", ".metadata", ".meta", ".meta.tmp"))
        for p, st in _files(path, side, 40):
            e = _entry("Sidecar", p, st)
            e.update({"isLocked": None, "classification": None, "isOrphan": False, "status": "sidecar", "mountedOn": None, "lastUserSid": None, "metaSource": None})
            entries.append(e)
        status = "OrphanLocks" if orphans else "Mounted" if locked else "Ok"
        shown = to_unc(path)
        msg = f"Container at {shown}. {orphans} orphaned lock(s), {locked} mounted." if orphans else f"Container folder at {shown}. Mounted={locked}."
        return probe("FSLogix", status, msg, shown, roots, entries, {"containerFiles": len(entries), "mounted": locked, "orphans": orphans, "hasHorizonSession": has_session})
    except OSError as ex:
        return probe("FSLogix", "Error", str(ex), to_unc(path), roots, entries, None)


# ---------------------------------------------------------------- FSLogix redirections + open files
def parse_redirections(path):
    try:
        if not _native() and os.path.islink(path):
            return None
        size = os.path.getsize(path)
        if size == 0 or size > 1_048_576:
            return None
        raw = open(path, "rb").read()
        root = ET.fromstring(raw)
        if root.tag.split("}")[-1].lower() != "frxprofilefolderredirection":
            return None
        try:
            mask = int(root.get("ExcludeCommonFolders") or 0)
        except ValueError:
            mask = 0

        def entries(group, item):
            out = []
            for g in root:
                if g.tag.split("}")[-1] != group:
                    continue
                for n in g:
                    if n.tag.split("}")[-1] != item:
                        continue
                    try:
                        copy = int(n.get("Copy") or 0)
                    except ValueError:
                        copy = 0
                    t = "".join(n.itertext()).strip()
                    if t:
                        out.append({"path": t, "copy": copy})
            return out
        return {"excludeCommonFolders": mask, "excludes": entries("Excludes", "Exclude"), "includes": entries("Includes", "Include")}
    except (OSError, ET.ParseError, ValueError):
        return None


def list_redirections(d, config_root):
    rows = []
    local = to_local(d)
    if not local or not os.path.isdir(local):
        return {"ok": False, "root": config_root, "path": d, "error": "Redirections folder not found.", "rows": rows}
    try:
        for p, st in _files(local, lambda n: n.lower().endswith(".xml"), 100):
            parsed = parse_redirections(p)
            active = os.path.basename(p).lower() == "redirections.xml"
            rows.append({"name": os.path.basename(p), "path": to_unc(p), "isActive": active, "activeLabel": "Active" if active else "Snapshot", "length": st.st_size,
                         "lastWrite": mtime_local(st.st_mtime), "excludeCommonFolders": parsed["excludeCommonFolders"] if parsed else None,
                         "excludeCount": len(parsed["excludes"]) if parsed else 0, "includeCount": len(parsed["includes"]) if parsed else 0,
                         "excludes": parsed["excludes"][:40] if parsed else None, "includes": parsed["includes"][:40] if parsed else None,
                         "parseOk": parsed is not None})
        rows.sort(key=lambda r: (not r["isActive"], r["name"]))
        return {"ok": True, "root": config_root, "path": d, "rows": rows}
    except OSError as ex:
        return {"ok": False, "root": config_root, "path": d, "error": str(ex), "rows": rows}


def diagnose_open_files(vhd_path, runner=pwsh.run):
    if not vhd_path.startswith("\\\\"):
        return {"status": "BadPath", "message": "VHD path is not a UNC path; cannot identify the file server.", "rows": []}
    parts = [p for p in vhd_path.split("\\") if p]
    if len(parts) < 3:
        return {"status": "BadPath", "message": "UNC path does not have the expected \\\\server\\share\\... shape.", "rows": []}
    server, share, name = parts[0], parts[1], ntpath.basename(vhd_path)
    obj, error = runner(pwsh.collector("SmbOpenFiles.ps1"), {"server": server, "share": share, "fileName": name}, 45)
    if obj is not None:
        return obj
    return {"status": "Error", "message": error or "No output from Get-SmbOpenFile probe.", "server": server, "share": share, "fileName": name, "rows": []}


# ---------------------------------------------------------------- housekeeping
def infer_sam(folder):
    name = folder.strip()
    m = STAGED.match(name)
    if m:
        name = m.group("base")
    if SID_ONLY.match(name):
        return "", name, "sidOnly"
    m = SAM_SID.match(name)
    if m:
        return m.group("sam"), m.group("sid"), "samSid"
    m = SID_SAM.match(name)
    if m:
        return m.group("sam"), m.group("sid"), "sidSam"
    return name, "", "bare"


def dedupe_roots(roots):
    seen, out = set(), []
    for r in roots:
        if not r or not r.strip():
            continue
        n = r.rstrip("\\/").lower()
        if n not in seen:
            seen.add(n)
            out.append(r)
    return out


def parse_when_changed(v):
    if not v:
        return None
    s = str(v).strip()
    m = re.match(r"^(\d{14})(?:\.\d+)?Z?$", s)
    try:
        if m:
            return dt.datetime.strptime(m.group(1), "%Y%m%d%H%M%S").replace(tzinfo=dt.timezone.utc)
        d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def _ad_info(attrs):
    def first(n):
        v = (attrs or {}).get(n)
        return (v[0] if v else None) if isinstance(v, list) else v
    try:
        uac = int(first("userAccountControl") or 0)
    except (TypeError, ValueError):
        uac = 0
    return {"disabled": bool(uac & 2), "whenChanged": parse_when_changed(first("whenChanged")), "sam": first("sAMAccountName")}


def annotate_ad(rows, ad, domain, now):
    def mark(r, info):
        r["adStatus"] = "Disabled" if info["disabled"] else "Enabled"
        if info["disabled"] and info["whenChanged"]:
            r["disabledDays"] = int((now - info["whenChanged"]).total_seconds() // 86400)
            r["disabledRecent"] = r["disabledDays"] <= 30
    sams, seen = [], set()
    for r in rows:
        if r["sam"] and r["sam"].lower() not in seen:
            seen.add(r["sam"].lower())
            sams.append(r["sam"])
    found = {k.lower(): _ad_info(v) for k, v in (ad.lookup_sams(sams, domain) if sams else {}).items()}
    for r in rows:
        if r["sam"]:
            info = found.get(r["sam"].lower())
            if info is None:
                r["adStatus"] = "NotFound"
            else:
                mark(r, info)
    for r in [x for x in rows if not x["sam"] and x["sid"] and x["adStatus"] == "Unknown"][:80]:
        try:
            a = ad.lookup_sid(r["sid"], domain)
            if a is None:
                r["adStatus"] = "NotFound"
                continue
            info = _ad_info(a)
            info["whenChanged"] = None
            mark(r, info)
            if info["sam"]:
                r["sam"] = info["sam"]
        except Exception:  # noqa: BLE001
            r["adStatus"] = "LookupFailed"
    for r in rows:
        if r["adStatus"] == "Unknown":
            r["adStatus"] = "LookupFailed"


def build_summary(product, roots, annotate, max_folders, ad, domain=None):
    started = dt.datetime.now(dt.timezone.utc)
    t0 = time.monotonic()
    started_s = started.isoformat().replace("+00:00", "Z")
    roots = dedupe_roots(roots)
    if not roots:
        return {"product": product, "status": "NoRootsConfigured", "message": f"No {product} profile share roots configured.", "roots": [], "totalFolders": 0,
                "enabledCount": 0, "disabledCount": 0, "notFoundCount": 0, "lookupFailedCount": 0, "disabledLast30Count": 0, "stagedCount": 0,
                "filteredOut": 0, "truncated": False, "annotateAd": annotate, "scannedAtUtc": started_s, "sampleRows": []}
    rows, errors, filtered, truncated = [], [], 0, False
    for root in roots:
        try:
            local = to_local(root)
            if not local or not os.path.isdir(local):
                errors.append(f"Profile share root '{root}' is not reachable from this session.")
                continue
            with os.scandir(local) as it:
                for e in it:
                    if not e.is_dir():
                        continue
                    if not e.name.strip() or e.name.lower() in SYSTEM_FOLDERS:
                        filtered += 1
                        continue
                    if len(rows) >= max_folders:
                        truncated = True
                        break
                    sam, sid, src = infer_sam(e.name)
                    rows.append({"folderName": e.name, "path": to_unc(join(local, e.name)), "root": root, "sam": sam, "sid": sid, "inferSource": src,
                                 "isStaged": bool(STAGED.match(e.name)), "lastWrite": e.stat().st_mtime, "adStatus": "Unknown",
                                 "disabledRecent": False, "disabledDays": None})
            if truncated:
                break
        except OSError as ex:
            errors.append(f"Enumerating '{root}' failed: {ex}")
    if annotate and rows and (domain or "").strip():
        try:
            annotate_ad(rows, ad, domain, started)
        except Exception as ex:  # noqa: BLE001
            errors.append("AD annotate failed: " + str(ex))
            for r in rows:
                if r["adStatus"] == "Unknown":
                    r["adStatus"] = "LookupFailed"
    n = lambda f: sum(1 for r in rows if f(r))
    enabled, disabled, notfound = n(lambda r: r["adStatus"] == "Enabled"), n(lambda r: r["adStatus"] == "Disabled"), n(lambda r: r["adStatus"] == "NotFound")
    failed, recent, staged = n(lambda r: r["adStatus"] in ("LookupFailed", "Unknown")), n(lambda r: r["disabledRecent"]), n(lambda r: r["isStaged"])
    if errors and not rows:
        status, message = "RootUnreachable", " | ".join(errors)
    elif errors:
        status, message = "PartialError", " | ".join(errors)
    else:
        status = "Ok"
        message = (f"{len(rows)} folder(s): {enabled} enabled, {disabled} disabled ({recent} in last 30 days), {notfound} orphan(s), "
                   f"{staged} staged, {failed} lookup failure(s).")
        if truncated:
            message += f" Truncated at {max_folders}."
        if not annotate:
            message += " AD annotate skipped."
    ordered = sorted(rows, key=lambda r: (r["adStatus"] == "Disabled", r["disabledRecent"], r["adStatus"] == "NotFound", r["lastWrite"]), reverse=True)[:40]
    sample = [{"folderName": r["folderName"], "path": r["path"], "sam": r["sam"], "sid": r["sid"], "adStatus": r["adStatus"], "isStaged": r["isStaged"],
               "disabledRecent": r["disabledRecent"], "disabledDays": r["disabledDays"], "lastWriteUtc": mtime_utc(r["lastWrite"])} for r in ordered]
    return {"product": product, "status": status, "message": message, "roots": roots, "totalFolders": len(rows), "enabledCount": enabled,
            "disabledCount": disabled, "notFoundCount": notfound, "lookupFailedCount": failed, "disabledLast30Count": recent, "stagedCount": staged,
            "filteredOut": filtered, "truncated": truncated, "annotateAd": annotate, "scannedAtUtc": started_s,
            "elapsedMs": int((time.monotonic() - t0) * 1000), "sampleRows": sample}
