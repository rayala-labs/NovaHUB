"""Hard read-only guard for every query sent to the Horizon Events database.

Only one SELECT, against the live event tables of the configured prefix
(<P>event, <P>event_data), each read WITH (NOLOCK). No other statement, no
second batch, no temp table, no procedure, no *_historical table (the
historical data table is a very large unindexed heap). A blocked query raises
before it reaches the helper. There is no flag that widens this.
"""

from __future__ import annotations

import re

FORBIDDEN = (
    "INSERT",
    "UPDATE",
    "DELETE",
    "MERGE",
    "EXEC",
    "EXECUTE",
    "DROP",
    "ALTER",
    "CREATE",
    "TRUNCATE",
    "GRANT",
    "REVOKE",
    "DENY",
    "INTO",
    "OPENROWSET",
    "OPENQUERY",
    "OPENDATASOURCE",
    "DBCC",
    "BACKUP",
    "RESTORE",
    "WAITFOR",
    "SHUTDOWN",
    "KILL",
    "DECLARE",
    "SET",
    "USE",
    "BULK",
    "RECONFIGURE",
    "UPDATETEXT",
    "WRITETEXT",
    "READTEXT",
)
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_$#@]*")
_TABLE = re.compile(
    r"\b(?:FROM|JOIN)\s+((?:\[?dbo\]?\.)?\[?([A-Za-z0-9_#@$]+)\]?)\s*"
    r"(?:AS\s+)?([A-Za-z_][A-Za-z0-9_]*)?\s*(WITH\s*\(\s*NOLOCK\s*\))?",
    re.IGNORECASE,
)


class QueryBlocked(RuntimeError):
    def __init__(self, reason: str) -> None:
        super().__init__(
            f"Blocked query: {reason}. Nova Hub is read-only "
            "against the Events database (one SELECT, live tables, NOLOCK)."
        )
        self.reason = reason


def _strip(sql: str) -> str:
    """Drop string literals and refuse comments (nothing may hide in them)."""
    if "--" in sql or "/*" in sql:
        raise QueryBlocked("comments are not allowed")
    return re.sub(r"'(?:[^']|'')*'", "''", sql)


def assert_select_only(sql: str, prefix: str) -> None:
    if not re.fullmatch(r"[A-Za-z]{1,8}", prefix or ""):
        raise QueryBlocked("bad table prefix")
    body = _strip(sql).strip()
    if ";" in body:
        raise QueryBlocked("one statement only")
    if not re.match(r"^SELECT\b", body, re.IGNORECASE):
        raise QueryBlocked("must start with SELECT")
    words = {w.upper() for w in _WORD.findall(body)}
    bad = sorted(words & set(FORBIDDEN))
    if bad:
        raise QueryBlocked(f"keyword not allowed: {bad[0]}")
    if any(w.startswith(("XP_", "SP_")) for w in words):
        raise QueryBlocked("procedures are not allowed")
    if "#" in body or "@@" in body:
        raise QueryBlocked("temp tables and globals are not allowed")
    allowed = {f"{prefix}EVENT", f"{prefix}EVENT_DATA"}
    tables = _TABLE.findall(body)
    if not tables:
        raise QueryBlocked("no table")
    if len(tables) != len(re.findall(r"\b(?:FROM|JOIN)\b", body, re.IGNORECASE)):
        raise QueryBlocked("every FROM/JOIN must name a table")
    for _full, name, _alias, nolock in tables:
        if name.upper() not in allowed:
            raise QueryBlocked(f"table not allowed: {name}")
        if not nolock:
            raise QueryBlocked(f"{name} must be read WITH (NOLOCK)")
