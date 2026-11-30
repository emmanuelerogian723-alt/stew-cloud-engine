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
]

def init():
    for s in SCHEMA:
        run(s)
