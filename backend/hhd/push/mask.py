"""Redaction for push / Events DB messages before they reach a log, the status file or the UI."""
from __future__ import annotations

import logging
import re

R = "[REDACTED]"
_RULES = (
    (re.compile(r"(?i)\b(authorization)(\s*[:=]\s*)(bearer\s+|basic\s+)?[^\s,;]+"), lambda m: m.group(1) + m.group(2) + R),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+"), lambda m: "Bearer " + R),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*"), lambda m: R),
    (re.compile(r"(?i)\b(password|passwd|pwd|client_secret|client_assertion|access_token|refresh_token|id_token|token|api[_-]?key|secret)"
                r"([\"']?\s*[:=]\s*[\"']?)[^\s\"'&,;}]+"), lambda m: m.group(1) + m.group(2) + R),
    (re.compile(r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), lambda m: R),
)


def mask(text):
    if text is None:
        return None
    s = str(text)
    for rx, fn in _RULES:
        s = rx.sub(fn, s)
    return s


class MaskFilter(logging.Filter):
    def filter(self, record):
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001
            return True
        record.msg, record.args = mask(msg), None
        return True


def install(*names):
    for n in names:
        lg = logging.getLogger(n)
        if not any(isinstance(f, MaskFilter) for f in lg.filters):
            lg.addFilter(MaskFilter())
