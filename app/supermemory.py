"""Super Memory: the long-term brain an AI agent keeps between runs.

Plain tables, no vendor: namespaces, tags, importance, expiry and a scored recall
that blends keyword overlap, importance and recency. Recall is synchronous and cheap
so an agent can call it before every turn.
"""
import json, re, secrets, time
from . import db

WORD = re.compile(r"[a-z0-9_]+")

def _tokens(text: str) -> set[str]:
    return {w for w in WORD.findall((text or "").lower()) if len(w) > 1}

def ensure():
    db.run("""CREATE TABLE IF NOT EXISTS mem_super(
        id TEXT PRIMARY KEY, account_id TEXT, ns TEXT, content TEXT, tags TEXT,
        importance REAL DEFAULT 3, created INTEGER, updated INTEGER, expires INTEGER, hits INTEGER DEFAULT 0)""")
    db.run("CREATE INDEX IF NOT EXISTS idx_super_ns ON mem_super(account_id, ns)")

def remember(aid: str, ns: str, content, tags=None, importance: float = 3, ttl: int = 0) -> dict:
    ensure()
    now = int(time.time())
    mid = "mem_" + secrets.token_hex(8)
    text = content if isinstance(content, str) else json.dumps(content)
    db.run("INSERT INTO mem_super(id,account_id,ns,content,tags,importance,created,updated,expires,hits) VALUES(?,?,?,?,?,?,?,?,?,0)",
           [mid, aid, ns, text, json.dumps(tags or []), float(importance), now, now, now + ttl if ttl else 0])
    return {"id": mid, "namespace": ns, "importance": importance}

def recall(aid: str, ns: str, query: str, top_k: int = 5) -> list[dict]:
    ensure()
    now = int(time.time())
    rows = db.rows("SELECT * FROM mem_super WHERE account_id=? AND ns=? AND (expires=0 OR expires>?)", [aid, ns, now])
    q = _tokens(query)
    out = []
    for r in rows:
        body = r["content"] or ""
        t = _tokens(body) | _tokens(" ".join(json.loads(r["tags"] or "[]")))
        overlap = len(q & t) / (len(q) or 1)
        age_days = max(0, (now - (r["updated"] or now)) / 86400)
        recency = 1 / (1 + age_days / 7)
        score = round(0.6 * overlap + 0.25 * (float(r["importance"] or 3) / 5) + 0.15 * recency, 4)
        if q and overlap == 0 and float(r["importance"] or 3) < 4:
            continue
        out.append({"id": r["id"], "content": body, "tags": json.loads(r["tags"] or "[]"),
                    "importance": r["importance"], "score": score, "age_days": round(age_days, 1)})
    out.sort(key=lambda x: x["score"], reverse=True)
    if not out:
        # nothing matched the words: still hand back the strongest memories so the agent keeps context
        for r in sorted(rows, key=lambda x: (-float(x["importance"] or 3), -(x["updated"] or 0)))[:3]:
            out.append({"id": r["id"], "content": r["content"], "tags": json.loads(r["tags"] or "[]"),
                        "importance": r["importance"], "score": 0.0,
                        "age_days": round(max(0, (now - (r["updated"] or now)) / 86400), 1)})
    if out:
        db.run("UPDATE mem_super SET hits=COALESCE(hits,0)+1 WHERE id IN (%s)" % ",".join("?" * len(out)),
               [x["id"] for x in out[:10]])
    return out[:top_k]

def listing(aid: str, ns: str = "", limit: int = 100) -> list[dict]:
    ensure()
    if ns:
        rows = db.rows("SELECT * FROM mem_super WHERE account_id=? AND ns=? ORDER BY updated DESC LIMIT ?", [aid, ns, limit])
    else:
        rows = db.rows("SELECT * FROM mem_super WHERE account_id=? ORDER BY updated DESC LIMIT ?", [aid, limit])
    return [{"id": r["id"], "namespace": r["ns"], "content": r["content"], "tags": json.loads(r["tags"] or "[]"),
             "importance": r["importance"], "created": r["created"], "hits": r["hits"]} for r in rows]

def forget(aid: str, mid: str) -> int:
    ensure()
    db.run("DELETE FROM mem_super WHERE account_id=? AND id=?", [aid, mid]); return 1

def namespaces(aid: str) -> list[dict]:
    ensure()
    return db.rows("SELECT ns AS namespace, COUNT(*) n FROM mem_super WHERE account_id=? GROUP BY ns ORDER BY n DESC", [aid])
