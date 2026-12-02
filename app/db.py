"""Turso (libSQL) over its HTTP pipeline API. Pure httpx: no native deps, tiny memory."""
import httpx
from . import config

def _base() -> str:
    u = config.TURSO_URL
    if u.startswith("libsql://"):
        u = "https://" + u[len("libsql://"):]
    return u.rstrip("/")

def _val(v):
    if v is None: return {"type": "null"}
    if isinstance(v, bool): return {"type": "integer", "value": str(int(v))}
    if isinstance(v, int): return {"type": "integer", "value": str(v)}
    if isinstance(v, float): return {"type": "float", "value": v}
    return {"type": "text", "value": str(v)}

def _unval(c):
    if c is None or c.get("type") == "null": return None
    t, v = c.get("type"), c.get("value")
    if t == "integer": return int(v)
    if t == "float": return float(v)
    return v

_client = httpx.Client(timeout=20)

def run(sql: str, args: list | None = None) -> dict:
    stmt = {"sql": sql, "args": [_val(a) for a in (args or [])]}
    r = _client.post(f"{_base()}/v2/pipeline",
                     headers={"Authorization": f"Bearer {config.TURSO_TOKEN}"},
                     json={"requests": [{"type": "execute", "stmt": stmt}, {"type": "close"}]})
    r.raise_for_status()
    res = r.json()["results"][0]
    if res.get("type") == "error":
        raise RuntimeError(res["error"]["message"])
    out = res["response"]["result"]
    cols = [c["name"] for c in out.get("cols", [])]
    rows = [dict(zip(cols, [_unval(c) for c in row])) for row in out.get("rows", [])]
    return {"cols": cols, "rows": rows, "affected": out.get("affected_row_count", 0),
            "last_id": out.get("last_insert_rowid")}

def rows(sql, args=None): return run(sql, args)["rows"]
def one(sql, args=None):
    r = rows(sql, args); return r[0] if r else None

SCHEMA = [
 """CREATE TABLE IF NOT EXISTS accounts(
      id TEXT PRIMARY KEY, email TEXT UNIQUE, name TEXT, plan TEXT DEFAULT 'free',
      created_at INTEGER)""",
 """CREATE TABLE IF NOT EXISTS api_keys(
      id TEXT PRIMARY KEY, account_id TEXT, key_hash TEXT UNIQUE, prefix TEXT,
      label TEXT, scopes TEXT DEFAULT '*', revoked INTEGER DEFAULT 0,
      created_at INTEGER, last_used INTEGER)""",
 """CREATE TABLE IF NOT EXISTS usage(
      id INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT, service TEXT,
      units REAL, ts INTEGER, day TEXT)""",
 """CREATE INDEX IF NOT EXISTS usage_acc_day ON usage(account_id, day, service)""",
 """CREATE TABLE IF NOT EXISTS kv(
      account_id TEXT, k TEXT, v TEXT, expires INTEGER,
      PRIMARY KEY(account_id, k))""",
 """CREATE TABLE IF NOT EXISTS files(
      id TEXT PRIMARY KEY, account_id TEXT, name TEXT, size INTEGER,
      ctype TEXT, r2_key TEXT, created_at INTEGER)""",
 """CREATE TABLE IF NOT EXISTS jobs(
      id TEXT PRIMARY KEY, account_id TEXT, kind TEXT, payload TEXT,
      status TEXT DEFAULT 'queued', result TEXT, run_at INTEGER,
      attempts INTEGER DEFAULT 0, created_at INTEGER)""",
 """CREATE TABLE IF NOT EXISTS vectors(
      id TEXT, account_id TEXT, collection TEXT, text TEXT, meta TEXT,
      emb TEXT, PRIMARY KEY(account_id, collection, id))""",
 """CREATE TABLE IF NOT EXISTS tenant_dbs(
      account_id TEXT, name TEXT, created_at INTEGER, PRIMARY KEY(account_id, name))""",
 # ---- console: real sign in, sessions, product subscriptions, activity
 """CREATE TABLE IF NOT EXISTS sessions(
      id TEXT PRIMARY KEY, account_id TEXT, token_hash TEXT UNIQUE,
      created_at INTEGER, expires INTEGER, ua TEXT)""",
 """CREATE INDEX IF NOT EXISTS sessions_acct ON sessions(account_id)""",
 """CREATE TABLE IF NOT EXISTS products(
      account_id TEXT, product TEXT, enabled_at INTEGER, config TEXT,
      PRIMARY KEY(account_id, product))""",
 """CREATE TABLE IF NOT EXISTS events(
      id INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT, kind TEXT,
      detail TEXT, ts INTEGER)""",
 """CREATE INDEX IF NOT EXISTS events_acct ON events(account_id, ts)""",
]

# Columns added after the first release. Applied idempotently so old accounts keep working.
MIGRATIONS = [
    ("accounts", "password_hash", "TEXT"),
    ("accounts", "marketing", "INTEGER DEFAULT 1"),
    ("accounts", "verified", "INTEGER DEFAULT 0"),
    ("accounts", "last_login", "INTEGER"),
    ("accounts", "avatar", "TEXT"),
]

def _columns(table: str) -> set:
    try:
        return {r["name"] for r in rows(f"PRAGMA table_info({table})")}
    except Exception:
        return set()

def init():
    for s in SCHEMA:
        run(s)
    for table, col, decl in MIGRATIONS:
        if col not in _columns(table):
            try:
                run(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
            except Exception as e:
                print("migration skip", table, col, str(e)[:80])


import csv as _csv, io as _io, re as _re

_SAFE = _re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")

def _check(name: str) -> str:
    if not _SAFE.match(name or ""):
        raise ValueError("Bad table name")
    return name

def table_info(aid: str, name: str) -> dict:
    name = _check(name)
    cols = run("PRAGMA table_info(%s)" % name)["rows"]
    if not cols:
        raise ValueError("No such table: " + name)
    n = one('SELECT COUNT(*) n FROM "%s"' % name)["n"]
    return {"table": name, "count": n,
            "schema": [{"name": c["name"], "type": c["type"], "pk": c["pk"]} for c in cols]}

def export_csv(aid: str, name: str, limit: int = 5000) -> str:
    name = _check(name)
    out = run('SELECT * FROM "%s" LIMIT %d' % (name, limit))
    buf = _io.StringIO()
    cols = out.get("columns") or out.get("cols") or ["empty"]
    w = _csv.DictWriter(buf, fieldnames=cols)
    w.writeheader()
    for r in out["rows"]:
        w.writerow(r)
    return buf.getvalue()
