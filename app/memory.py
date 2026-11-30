"""Stew Memory: key-value with TTL, for agent sessions and caches."""
import json, time
from . import db

def put(aid, k, v, ttl=None):
    exp = int(time.time()) + int(ttl) if ttl else None
    db.run("INSERT OR REPLACE INTO kv(account_id,k,v,expires) VALUES(?,?,?,?)", [aid, k, json.dumps(v), exp])

def get(aid, k):
    row = db.one("SELECT v,expires FROM kv WHERE account_id=? AND k=?", [aid, k])
    if not row: return None
    if row["expires"] and row["expires"] < time.time():
        db.run("DELETE FROM kv WHERE account_id=? AND k=?", [aid, k]); return None
    return json.loads(row["v"])

def delete(aid, k):
    db.run("DELETE FROM kv WHERE account_id=? AND k=?", [aid, k])

def keys(aid, prefix="", limit=200):
    return [r["k"] for r in db.rows("SELECT k FROM kv WHERE account_id=? AND k LIKE ? LIMIT ?",
                                    [aid, prefix.replace("%", "") + "%", limit])]
