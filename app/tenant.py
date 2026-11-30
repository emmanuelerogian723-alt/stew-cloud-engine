"""Stew Database: each account gets isolated SQL tables via a safe prefix, with a read/write endpoint."""
import re, time
from . import db

_BLOCK = re.compile(r"\b(attach|detach|pragma|vacuum|load_extension|sqlite_master|sqlite_sequence|api_keys|accounts|usage)\b", re.I)

def _prefix(aid): return "t_" + aid.replace("acc_", "") + "_"

def _rewrite(aid, sql: str) -> str:
    """Namespace every user table: `users` -> `t_<acct>_users`. Only plain identifiers allowed."""
    p = _prefix(aid)
    def sub(m): return f"{m.group(1)} {p}{m.group(2)}"
    return re.sub(r"\b(FROM|JOIN|INTO|UPDATE|TABLE|EXISTS)\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z_][A-Za-z0-9_]*)",
                  lambda m: m.group(0).replace(m.group(2), p + m.group(2)) if not m.group(2).upper() in ("NOT", "EXISTS", "SELECT") else m.group(0),
                  sql, flags=re.I)

def execute(aid, sql: str, args=None):
    if _BLOCK.search(sql): raise ValueError("That statement touches a protected object")
    if ";" in sql.strip().rstrip(";"): raise ValueError("One statement per call")
    rewritten = _rewrite(aid, sql.strip().rstrip(";"))
    res = db.run(rewritten, args)
    return {"rows": res["rows"], "columns": res["cols"], "affected": res["affected"], "last_id": res["last_id"]}

def tables(aid):
    p = _prefix(aid)
    return [r["name"][len(p):] for r in db.rows(
        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE ? ESCAPE '\\'",
        [p.replace("_", "\\_") + "%"])]
