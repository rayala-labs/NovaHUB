"""Configuration: appsettings.json (next to the app), then appsettings.Local.json (HHD_CONFIG or
%ProgramData%/NovaHub), then environment variables (Section__Key). Keys are case-insensitive."""
from __future__ import annotations

import json
import os
from typing import Any
from .paths import product_dir


def _ci_get(d: dict, key: str):
    if key in d:
        return d[key]
    lk = key.lower()
    for k, v in d.items():
        if k.lower() == lk:
            return v
    return None


def _ci_key(d: dict, key: str) -> str:
    lk = key.lower()
    for k in d:
        if k.lower() == lk:
            return k
    return key


def merge(base: dict, over: dict) -> dict:
    for k, v in over.items():
        bk = _ci_key(base, k)
        if isinstance(v, dict) and isinstance(base.get(bk), dict):
            merge(base[bk], v)
        else:
            base[bk] = v
    return base


def _set_path(root: dict, parts: list[str], value: str):
    cur: Any = root
    for i, p in enumerate(parts):
        last = i == len(parts) - 1
        if isinstance(cur, list):
            idx = int(p) if p.isdigit() else None
            if idx is None:
                return
            while len(cur) <= idx:
                cur.append({} if not last else None)
            if last:
                cur[idx] = value
            else:
                if not isinstance(cur[idx], (dict, list)):
                    cur[idx] = {}
                cur = cur[idx]
            continue
        k = _ci_key(cur, p)
        if last:
            cur[k] = value
        else:
            nxt = cur.get(k)
            if not isinstance(nxt, (dict, list)):
                nxt = [] if parts[i + 1].isdigit() else {}
                cur[k] = nxt
            cur = nxt


class Config:
    def __init__(self, data: dict | None = None):
        self.data = data or {}

    def section(self, path: str) -> dict:
        v = self.get(path)
        return v if isinstance(v, dict) else {}

    def get(self, path: str, default=None):
        cur: Any = self.data
        for p in path.split(":"):
            if isinstance(cur, dict):
                cur = _ci_get(cur, p)
            elif isinstance(cur, list) and p.isdigit() and int(p) < len(cur):
                cur = cur[int(p)]
            else:
                return default
            if cur is None:
                return default
        return cur

    def str(self, path: str, default: str = "") -> str:
        v = self.get(path)
        return default if v is None else str(v)

    def int(self, path: str, default: int = 0) -> int:
        v = self.get(path)
        try:
            return int(v) if v is not None and str(v).strip() != "" else default
        except (TypeError, ValueError):
            return default

    def float(self, path: str, default: float = 0.0) -> float:
        v = self.get(path)
        try:
            return float(v) if v is not None and str(v).strip() != "" else default
        except (TypeError, ValueError):
            return default

    def bool(self, path: str, default: bool = False) -> bool:
        v = self.get(path)
        if v is None:
            return default
        if isinstance(v, bool):
            return v
        return str(v).strip().lower() in ("1", "true", "yes", "on")

    def list(self, path: str) -> list:
        v = self.get(path)
        if isinstance(v, list):
            return [x for x in v if x is not None]
        if isinstance(v, dict) and all(k.isdigit() for k in v):
            return [v[k] for k in sorted(v, key=int)]
        return []


def local_config_path(env=os.environ) -> str | None:
    o = env.get("HHD_CONFIG")
    if o and o.strip():
        return o.strip().strip('"')
    pd = env.get("ProgramData")
    return os.path.join(product_dir(pd), "appsettings.Local.json") if pd else None


def load(app_dir: str, env=os.environ, extra: dict | None = None) -> tuple[Config, str | None]:
    data: dict = {}
    files = [os.path.join(app_dir, "appsettings.json")]
    envname = env.get("HHD_ENVIRONMENT") or env.get("ASPNETCORE_ENVIRONMENT") or "Production"
    files.append(os.path.join(app_dir, f"appsettings.{envname}.json"))
    local = local_config_path(env)
    used_local = None
    if local and os.path.isfile(local):
        files.append(local)
        used_local = local
    for f in files:
        if os.path.isfile(f):
            with open(f, encoding="utf-8-sig") as fh:
                merge(data, json.load(fh))
    for k, v in env.items():
        if "__" in k and not k.upper().startswith(("ASPNETCORE_", "DOTNET_")):
            _set_path(data, k.split("__"), v)
    if extra:
        merge(data, extra)
    return Config(data), used_local
