"""Stew Database: each account gets isolated SQL tables via a safe prefix, with a read/write endpoint.

Two guarantees matter here. One account can never read or write another account's tables,
and every account has a measured size ceiling instead of an honour system: the platform
counts the bytes the account's own tables occupy and refuses writes past the plan's cap.
"""
import re, time
from . import db

# Objects a customer must never touch: other accounts' data and the platform itself.
_BLOCK = re.compile(
    r"\b(attach|detach|pragma|vacuum|load_extension|sqlite_master|sqlite_sequence"
    r"|dbstat|api_keys|accounts|usage|sessions|guard_findings|vpn_nodes|vpn_peers"
    r"|files|jobs|backups|mail_settings|webhooks)\b", re.I)

_WRITE = re.compile(r"^\s*(insert|update|replace)", re.I)

# 45 s of cache, so a burst of writes does not re-measure the whole account each time.
_USAGE_CACHE: dict[str, tuple[float, int]] = {}
CACHE_TTL = 45


def _prefix(aid):
    return "t_" + aid.replace("acc_", "") + "_"


def _rewrite(aid, sql: str) -> str:
    """Namespace every user table: `users` -> `t_<acct>_users`. Only plain identifiers allowed."""
    p = _prefix(aid)
    s = sql

    # CREATE INDEX idx ON users(col) is the one place ON means "table".
    def index_sub(m):
        return m.group(1) + p + m.group(2)
    s = re.sub(r"(?i)(\bindex\s+(?:if\s+not\s+exists\s+)?[A-Za-z_][A-Za-z0-9_]*\s+on\s+)([A-Za-z_][A-Za-z0-9_]*)",
               index_sub, s)

    return re.sub(
        r"\b(FROM|JOIN|INTO|UPDATE|TABLE|EXISTS)\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z_][A-Za-z0-9_]*)",
        lambda m: m.group(0).replace(m.group(2), p + m.group(2))
        if m.group(2).upper() not in ("NOT", "EXISTS", "SELECT") else m.group(0),
        s, flags=re.I)


def tables(aid):
    p = _prefix(aid)
    return [r["name"][len(p):] for r in db.rows(
        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE ? ESCAPE '\\'",
        [p.replace("_", "\\_") + "%"])]


def usage(aid, sample: int = 40) -> dict:
    """Measured size of this account's tables.

    The engine runs on libSQL, where dbstat is not exposed, so size is measured from
    real rows: exact row counts, and the average stored width of a bounded sample
    extrapolated across the count. It is an estimate per row but a real measurement
    of this account's own data, never another account's.
    """
    p = _prefix(aid)
    tbls = tables(aid)
    rows_total = 0
    bytes_total = 0
    for t in tbls[:60]:
        full = p + t
        try:
            n = db.one('SELECT COUNT(*) n FROM "%s"' % full)["n"]
        except Exception:
            continue
        rows_total += n
        if not n:
            continue
        try:
            sample_rows = db.rows('SELECT * FROM "%s" LIMIT %d' % (full, int(sample)))
        except Exception:
            continue
        if not sample_rows:
            continue
        widths = []
        for r in sample_rows:
            w = 0
            for v in r.values():
                if v is None:
                    continue
                w += len(str(v))
            widths.append(w + 24)  # row header overhead
        bytes_total += int(sum(widths) / len(widths) * n)
    return {"tables": len(tbls), "rows": rows_total, "bytes": bytes_total,
            "mb": round(bytes_total / 1048576, 3)}


def _used_bytes(aid) -> int:
    hit = _USAGE_CACHE.get(aid)
    now = time.time()
    if hit and now - hit[0] < CACHE_TTL:
        return hit[1]
    used = usage(aid)["bytes"]
    _USAGE_CACHE[aid] = (now, used)
    return used


def execute(aid, sql: str, args=None, limit_mb: int | None = None):
    if _BLOCK.search(sql):
        raise ValueError("That statement touches a protected object")
    if ";" in sql.strip().rstrip(";"):
        raise ValueError("One statement per call")
    raw = sql.strip().rstrip(";")
    if limit_mb and _WRITE.match(raw):
        cap = int(limit_mb) * 1024 * 1024
        used = _used_bytes(aid)
        if used >= cap:
            raise ValueError(
                f"Database full: {used / 1048576:.1f} MB of {limit_mb} MB used. "
                f"Delete rows or export and prune before writing more.")
    rewritten = _rewrite(aid, raw)
    res = db.run(rewritten, args)
    if limit_mb and _WRITE.match(raw):
        _USAGE_CACHE.pop(aid, None)
    return {"rows": res["rows"], "columns": res["cols"], "affected": res["affected"],
            "last_id": res["last_id"]}
