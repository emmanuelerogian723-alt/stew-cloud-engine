"""The four things Supabase has that Stew Database did not.

  policies   per table, per operation, allow or deny, with an optional row filter
  triggers   real SQLite triggers, namespaced like every other table
  changes    a change feed written on every write, so clients can poll what moved
  batch      many statements in one round trip, the substitute for a connection pool
"""
import json, re, time
from . import db

OPS = ("select", "insert", "update", "delete")


def init():
    db.run("CREATE TABLE IF NOT EXISTS db_policies(account_id TEXT, table_name TEXT, op TEXT, "
           "allow INTEGER DEFAULT 1, row_filter TEXT DEFAULT '', created_at INTEGER)")
    db.run("CREATE TABLE IF NOT EXISTS db_changes(id INTEGER PRIMARY KEY AUTOINCREMENT, "
           "account_id TEXT, table_name TEXT, op TEXT, ts INTEGER, preview TEXT)")
    db.run("CREATE INDEX IF NOT EXISTS db_changes_acc ON db_changes(account_id, ts)")


_OP = re.compile(r"^\s*(select|insert|replace|update|delete)\b", re.I)
_FROM = re.compile(r"\b(?:from|into|update|table)\s+\"?([A-Za-z_][A-Za-z0-9_.]*)\"?", re.I)


def _table_of(sql: str) -> str:
    m = _FROM.search(sql)
    return (m.group(1) if m else "").split(".")[-1].lower()


def _op_of(sql: str) -> str:
    m = _OP.match(sql)
    if not m:
        return ""
    o = m.group(1).lower()
    return "insert" if o == "replace" else o


def policies(aid: str) -> list[dict]:
    return db.rows("SELECT table_name,op,allow,row_filter FROM db_policies WHERE account_id=? "
                   "ORDER BY table_name,op", [aid])


def set_policy(aid: str, table: str, op: str, allow: bool, row_filter: str = "") -> dict:
    op = op.lower()
    if op not in OPS:
        raise ValueError("op must be one of " + ", ".join(OPS))
    db.run("DELETE FROM db_policies WHERE account_id=? AND table_name=? AND op=?", [aid, table, op])
    db.run("INSERT INTO db_policies(account_id,table_name,op,allow,row_filter,created_at) "
           "VALUES(?,?,?,?,?,?)", [aid, table, op, 1 if allow else 0, row_filter[:300], int(time.time())])
    return {"table_name": table, "op": op, "allow": bool(allow), "row_filter": row_filter}


def clear_policy(aid: str, table: str, op: str | None = None) -> int:
    if op:
        db.run("DELETE FROM db_policies WHERE account_id=? AND table_name=? AND op=?", [aid, table, op.lower()])
    else:
        db.run("DELETE FROM db_policies WHERE account_id=? AND table_name=?", [aid, table])
    return 1


def guard(aid: str, sql: str):
    """Refuse a statement the account's own policies forbid."""
    op, table = _op_of(sql), _table_of(sql)
    if not op or not table:
        return
    row = db.one("SELECT allow FROM db_policies WHERE account_id=? AND table_name=? AND op=?",
                 [aid, table, op])
    if row and not row["allow"]:
        raise ValueError(f"Policy denies {op.upper()} on {table}")


def record(aid: str, sql: str, args, out):
    """Write a change-feed row for every mutation, with a small preview, never full rows."""
    op, table = _op_of(sql), _table_of(sql)
    if op not in ("insert", "update", "delete") or not table:
        return
    preview = {"op": op, "table": table}
    if out and isinstance(out, dict):
        preview["affected"] = out.get("affected")
        if out.get("last_id") is not None:
            preview["id"] = out.get("last_id")
    db.run("INSERT INTO db_changes(account_id,table_name,op,ts,preview) VALUES(?,?,?,?,?)",
           [aid, table, op, int(time.time() * 1000), json.dumps(preview)[:400]])


def changes(aid: str, table: str = "", since: int = 0, limit: int = 50) -> list[dict]:
    q = "SELECT id,table_name,op,ts,preview FROM db_changes WHERE account_id=? AND ts>?"
    a = [aid, int(since or 0)]
    if table:
        q += " AND table_name=?"
        a.append(table.lower())
    q += " ORDER BY id ASC LIMIT ?"
    a.append(max(1, min(int(limit or 50), 200)))
    return db.rows(q, a)


def filter_rows(rows: list[dict], expr: str) -> list[dict]:
    """A row filter for SELECT: `col = value` joined by AND. Anything else is ignored."""
    if not expr:
        return rows
    tests = []
    for part in re.split(r"\s+and\s+", expr, flags=re.I):
        m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$", part)
        if not m:
            continue
        col, val = m.group(1), m.group(2).strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "'\"":
            val = val[1:-1]
        tests.append((col, val))
    if not tests:
        return rows
    keep = []
    for r in rows:
        ok = True
        for col, val in tests:
            if col not in r:
                ok = False
                break
            if str(r.get(col)) != str(val):
                ok = False
                break
        if ok:
            keep.append(r)
    return keep


def row_filter(aid: str, table: str) -> str:
    row = db.one("SELECT row_filter FROM db_policies WHERE account_id=? AND table_name=? AND op='select'",
                 [aid, table])
    return (row or {}).get("row_filter") or ""
