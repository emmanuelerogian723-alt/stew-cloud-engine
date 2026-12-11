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


_IDENT = r'(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][A-Za-z0-9_]*)'


def _bare(name):
    n = (name or "").strip()
    if len(n) >= 2 and n[0] == n[-1] and n[0] in '"`[':
        return n[1:-1]
    return n


def _q(name):
    return '"' + name.replace('"', '""') + '"'


def _qualified(prefix, name):
    """`events` -> t_<acct>_events. `analytics.events` -> t_<acct>_analytics__events.

    Logical schemas give a project its own namespace inside one database without
    pretending SQLite has real schemas.
    """
    if "." in name:
        sch, tbl = name.split(".", 1)
        return prefix + _bare(sch) + "__" + _bare(tbl)
    return prefix + name


def _display(prefix, physical):
    rest = physical[len(prefix):]
    return rest.replace("__", ".", 1) if "__" in rest else rest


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

    def trigger_sub(m):
        return m.group(1) + _q(p + _bare(m.group(2)))
    s = re.sub(r"(?i)(\btrigger\s+(?:if\s+not\s+exists\s+)?[A-Za-z_][A-Za-z0-9_]*\s+.*?\bon\s+)(" + _IDENT + r")",
               trigger_sub, s)

    def table_sub(m):
        name = _bare(m.group(2))
        if name.upper() in ("NOT", "EXISTS", "SELECT", "IF"):
            return m.group(0)
        return m.group(1) + _q(_qualified(p, name))

    return re.sub(
        r"\b(FROM|JOIN|INTO|UPDATE|TABLE|EXISTS)\s+(?:IF\s+NOT\s+EXISTS\s+)?(" + _IDENT + r"(?:\." + _IDENT + r")?)",
        table_sub, s, flags=re.I)


def tables(aid):
    p = _prefix(aid)
    return [_display(p, r["name"]) for r in db.rows(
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
    from . import dbfeatures
    dbfeatures.guard(aid, sql)
    if _BLOCK.search(sql):
        raise ValueError("That statement touches a protected object")
    _is_trigger = sql.strip().lower().startswith("create trigger")
    if not _is_trigger and ";" in sql.strip().rstrip(";"):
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


# ── Supabase-style schema browser ────────────────────────────────
def _full(aid, name):
    """The real, namespaced table name, refusing anything that is not this account's."""
    bare = _bare(name)
    if not bare or bare.startswith("t_"):
        raise ValueError("Table names are used without a prefix")
    if bare not in tables(aid):
        raise ValueError("No such table: " + bare)
    return _qualified(_prefix(aid), bare)


def schema(aid, name):
    """Columns, types, keys, indexes and row count for one table."""
    full = _full(aid, name)
    cols = []
    try:
        for c in db.run("PRAGMA table_info(%s)" % _q(full))["rows"]:
            cols.append({"name": c.get("name"), "type": c.get("type") or "any",
                         "notnull": bool(c.get("notnull")), "default": c.get("dflt_value"),
                         "primary_key": bool(c.get("pk"))})
    except Exception:
        pass
    if not cols:
        # libSQL can refuse PRAGMA over the pipeline, so infer from a zero-row probe
        probe = db.run('SELECT * FROM %s LIMIT 1' % _q(full))
        cols = [{"name": c, "type": "any", "notnull": False, "default": None, "primary_key": False}
                for c in (probe.get("columns") or probe.get("cols") or [])]
    indexes = []
    try:
        for ix in db.run("PRAGMA index_list(%s)" % _q(full))["rows"]:
            nm = ix.get("name")
            idx_cols = [r.get("name") for r in db.run("PRAGMA index_info(%s)" % _q(nm))["rows"]]
            indexes.append({"name": nm, "unique": bool(ix.get("unique")), "columns": idx_cols})
    except Exception:
        pass
    count = db.run("SELECT COUNT(*) n FROM %s" % _q(full))["rows"][0]["n"]
    return {"table": _bare(name), "columns": cols, "indexes": indexes, "count": count}


def browse(aid, name, limit=50, offset=0, order="", q=""):
    """Rows from one table, with paging and an optional text filter across all columns."""
    full = _full(aid, name)
    limit = max(1, min(int(limit or 50), 500))
    offset = max(0, int(offset or 0))
    where, args = "", []
    if q:
        sch = schema(aid, name)["columns"]
        clauses = ["CAST(%s AS TEXT) LIKE ?" % _q(c["name"]) for c in sch]
        where = " WHERE (" + " OR ".join(clauses) + ")"
        args = ["%" + q + "%"] * len(clauses)
    order_by = ""
    if order:
        safe = [c["name"] for c in schema(aid, name)["columns"]]
        if order in safe:
            order_by = " ORDER BY %s" % _q(order)
    rows = db.run("SELECT * FROM %s%s%s LIMIT %d OFFSET %d" % (_q(full), where, order_by, limit, offset), args)
    total = db.run("SELECT COUNT(*) n FROM %s%s" % (_q(full), where), args)["rows"][0]["n"]
    return {"table": _bare(name), "rows": rows["rows"],
            "columns": rows.get("columns") or rows.get("cols") or [],
            "total": total, "limit": limit, "offset": offset}


def export_csv(aid, name, limit=5000):
    import csv, io
    full = _full(aid, name)
    out = db.run('SELECT * FROM %s LIMIT %d' % (_q(full), min(int(limit), 20000)))
    cols = out["columns"] or ["empty"]
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols)
    w.writeheader()
    for r in out["rows"]:
        w.writerow(r)
    return buf.getvalue()


# ── schemas, vectors and egress ──────────────────────────────────
def schemas(aid: str) -> list[dict]:
    """Logical schemas, derived from the tables that actually exist."""
    out: dict[str, int] = {}
    for t in tables(aid):
        sch = t.split(".", 1)[0] if "." in t else "public"
        out[sch] = out.get(sch, 0) + 1
    return [{"name": k, "tables": v} for k, v in sorted(out.items())]


def similar(aid: str, name: str, column: str, vector: list[float], limit: int = 10) -> dict:
    """Exact cosine search over the rows of one table.

    No approximate index is pretended. It reads up to 2000 rows, scores each one and
    returns the closest, which is honest for the row counts this database allows.
    """
    import json, math
    full = _full(aid, name)
    col = _bare(column)
    rows = db.run('SELECT rowid AS _rid, * FROM "%s" LIMIT 2000' % full)
    cols = rows.get("columns") or rows.get("cols") or []
    if col not in cols:
        raise ValueError("No such column: " + col)
    q = [float(x) for x in vector]
    qn = math.sqrt(sum(x * x for x in q)) or 1.0
    scored = []
    for r in rows["rows"]:
        raw = r.get(col)
        if raw is None:
            continue
        try:
            v = raw if isinstance(raw, list) else json.loads(raw)
            v = [float(x) for x in v]
        except Exception:
            continue
        if len(v) != len(q):
            continue
        vn = math.sqrt(sum(x * x for x in v)) or 1.0
        dot = sum(a * b for a, b in zip(q, v))
        scored.append((dot / (qn * vn), r))
    scored.sort(key=lambda x: -x[0])
    return {"table": _bare(name), "column": col, "scanned": len(rows["rows"]),
            "matches": [{"score": round(s, 4), "row": {k: v for k, v in r.items() if k != "_rid"}}
                        for s, r in scored[:max(1, min(limit, 50))]]}


def egress_mb(aid: str) -> float:
    import time as _t
    month = _t.strftime("%Y-%m")
    r = db.one("SELECT COALESCE(SUM(mb),0) n FROM egress WHERE account_id=? AND month=?", [aid, month])
    return round(float((r or {}).get("n") or 0), 3)


def add_egress(aid: str, nbytes: int):
    import time as _t
    if nbytes <= 0:
        return
    month = _t.strftime("%Y-%m")
    db.run("INSERT INTO egress(account_id, month, mb) VALUES(?,?,?)",
           [aid, month, nbytes / 1048576])


def check_egress(aid: str, plan: str):
    from fastapi import HTTPException
    from . import plans
    cap = plans.limits(plan).get("egress_mb") or 1024
    used = egress_mb(aid)
    if used >= cap:
        raise HTTPException(402, f"Monthly egress of {cap} MB is used up on the {plan} plan. "
                                 "Upgrade, or wait for the month to roll over.")
    return {"used_mb": used, "limit_mb": cap}
