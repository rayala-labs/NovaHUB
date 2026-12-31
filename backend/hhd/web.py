"""Small HTTP helpers that keep the JSON contract (camelCase, nulls included, {error} bodies)."""
from __future__ import annotations

import datetime as dt
import json
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse, Response


def _default(o):
    if isinstance(o, dt.datetime):
        if o.tzinfo is None:
            o = o.replace(tzinfo=dt.timezone.utc)
        return o.isoformat()
    if isinstance(o, (set, tuple)):
        return list(o)
    if hasattr(o, "to_json"):
        return o.to_json()
    raise TypeError(f"not JSON serializable: {type(o).__name__}")


def dumps(obj: Any) -> str:
    return json.dumps(obj, default=_default, ensure_ascii=False, separators=(",", ":"))


class Json(JSONResponse):
    def render(self, content: Any) -> bytes:
        return dumps(content).encode("utf-8")


def ok(obj: Any = None, status: int = 200) -> Json:
    return Json(obj, status_code=status)


def err(message: str, status: int = 400, **extra) -> Json:
    body = {"error": message}
    body.update(extra)
    return Json(body, status_code=status)


def unauthorized() -> Response:
    return Response(status_code=401)


class CI(dict):
    """Case-insensitive read view over a JSON object (ASP.NET binds bodies case-insensitively)."""

    def __init__(self, src=None):
        super().__init__()
        for k, v in (src or {}).items():
            super().__setitem__(str(k).lower(), v)

    def get(self, key, default=None):
        return super().get(key.lower(), default)

    def __getitem__(self, key):
        return super().__getitem__(key.lower())

    def __contains__(self, key):
        return super().__contains__(str(key).lower())

    def __setitem__(self, key, value):  # a value set server-side (e.g. envSource) reads back with get()
        super().__setitem__(str(key).lower(), value)

    def str(self, key):
        v = self.get(key)
        return v if isinstance(v, str) else (None if v is None else str(v))

    def bool(self, key, default=None):
        v = self.get(key)
        return v if isinstance(v, bool) else default

    def int(self, key, default=None):
        v = self.get(key)
        if isinstance(v, bool):
            return default
        if isinstance(v, int):
            return v
        if isinstance(v, float) and v.is_integer():
            return int(v)
        return default


class BadBody(Exception):
    pass


class BodyTooLarge(Exception):
    pass


MAX_BODY = 10 * 1024 * 1024        # signed-in requests; file uploads stream to disk (upload_tmp.py)
MAX_SIGNIN_BODY = 16 * 1024        # sign-in and first-run setup, open to anyone who can reach the Hub


async def read_body(request: Request, limit: int = MAX_BODY) -> bytes:
    """The request body. Stops at the limit, so an oversized request is never held in memory. Use this, not request.body()."""
    size = request.headers.get("content-length") or ""
    if size.isdigit() and int(size) > limit:
        raise BodyTooLarge()
    raw = bytearray()
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > limit:
            raise BodyTooLarge()
    return bytes(raw)


async def body(request: Request, required: bool = True, limit: int = MAX_BODY) -> CI | None:
    raw = await read_body(request, limit)
    if not raw.strip():
        if required:
            raise BadBody()
        return None
    try:
        data = json.loads(raw)
    except ValueError as ex:
        raise BadBody() from ex
    if data is None:
        if required:
            raise BadBody()
        return None
    if not isinstance(data, dict):
        raise BadBody()
    return CI(data)


def q_int(request: Request, name: str):
    v = request.query_params.get(name)
    if v is None or v == "":
        return None
    try:
        return int(v)
    except ValueError:
        raise BadBody()


def q_bool(request: Request, name: str):
    v = request.query_params.get(name)
    if v is None or v == "":
        return None
    if v.lower() in ("true", "1"):
        return True
    if v.lower() in ("false", "0"):
        return False
    raise BadBody()


def q_str(request: Request, name: str):
    return request.query_params.get(name)


def is_https(request: Request) -> bool:
    return request.url.scheme == "https"


def is_local(request: Request) -> bool:
    h = request.client.host if request.client else ""
    return h in ("127.0.0.1", "::1", "localhost") or h.startswith("127.")


def remote(request: Request) -> str:
    return request.client.host if request.client else "unknown"
