"""Bus: the runtime an AI agent needs to stay alive.

Sessions with heartbeats, a durable queue with leases and retries, an event log
and a tool registry. Everything is per account and survives a restart.
"""
import json, secrets, time
from . import db

def _now(): return int(time.time())

def init():
    for sql in (
        "CREATE TABLE IF NOT EXISTS bus_sessions(id TEXT PRIMARY KEY, account_id TEXT, agent TEXT, status TEXT DEFAULT 'active', meta TEXT, created_at INTEGER, last_seen INTEGER, expires_at INTEGER)",
        "CREATE TABLE IF NOT EXISTS bus_queue(id TEXT PRIMARY KEY, account_id TEXT, session_id TEXT, topic TEXT, payload TEXT, status TEXT DEFAULT 'queued', attempts INTEGER DEFAULT 0, lease_until INTEGER DEFAULT 0, result TEXT, created_at INTEGER, updated_at INTEGER)",
        "CREATE TABLE IF NOT EXISTS bus_events(id INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT, session_id TEXT, kind TEXT, detail TEXT, ts INTEGER)",
        "CREATE TABLE IF NOT EXISTS bus_tools(id TEXT PRIMARY KEY, account_id TEXT, name TEXT, schema TEXT, url TEXT, created_at INTEGER)",
        "CREATE INDEX IF NOT EXISTS bus_q ON bus_queue(account_id, topic, status)",
    ):
        try: db.run(sql)
        except Exception: pass
init()

def start(account_id, agent, ttl=3600, meta=None):
    sid = "bus_" + secrets.token_hex(6); now = _now()
    db.run("INSERT INTO bus_sessions(id,account_id,agent,status,meta,created_at,last_seen,expires_at) VALUES(?,?,?,?,?,?,?,?)",
           [sid, account_id, agent or "agent", "active", json.dumps(meta or {}), now, now, now + int(ttl)])
    return {"session_id": sid, "agent": agent, "expires_at": now + int(ttl), "heartbeat_in": 30}

def heartbeat(account_id, sid):
    row = db.one("SELECT id FROM bus_sessions WHERE id=? AND account_id=?", [sid, account_id])
    if not row: raise ValueError("No such session")
    db.run("UPDATE bus_sessions SET last_seen=?, status='active' WHERE id=?", [_now(), sid])
    return {"session_id": sid, "ok": True}

def end(account_id, sid):
    db.run("UPDATE bus_sessions SET status='closed' WHERE id=? AND account_id=?", [sid, account_id])
    return {"closed": sid}

def sessions(account_id):
    return db.rows("SELECT id,agent,status,created_at,last_seen,expires_at FROM bus_sessions WHERE account_id=? ORDER BY created_at DESC LIMIT 50", [account_id])

def enqueue(account_id, topic, payload, session_id=None, delay=0):
    qid = "msg_" + secrets.token_hex(6); now = _now() + int(delay)
    db.run("INSERT INTO bus_queue(id,account_id,session_id,topic,payload,status,attempts,lease_until,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
           [qid, account_id, session_id, topic or "default", json.dumps(payload), "queued", 0, 0, now, now])
    return {"id": qid, "topic": topic, "run_at": now}

def lease(account_id, topic=None, limit=10, timeout=60):
    now = _now(); limit = max(1, min(int(limit), 50)); out = []
    where = "account_id=? AND status IN ('queued','leased') AND lease_until<=? AND created_at<=?"
    args = [account_id, now, now]
    if topic: where += " AND topic=?"; args.append(topic)
    rows = db.rows(f"SELECT id,payload,attempts,topic FROM bus_queue WHERE {where} ORDER BY created_at LIMIT ?", args + [limit])
    for r in rows:
        db.run("UPDATE bus_queue SET status='leased', lease_until=?, attempts=attempts+1, updated_at=? WHERE id=?",
               [now + int(timeout), now, r["id"]])
        out.append({"id": r["id"], "topic": r["topic"], "payload": json.loads(r["payload"] or "null"), "attempts": r["attempts"] + 1})
    return {"messages": out, "lease_seconds": int(timeout)}

def ack(account_id, mid, ok=True, result=None):
    st = "done" if ok else "failed"
    db.run("UPDATE bus_queue SET status=?, result=?, lease_until=0, updated_at=? WHERE id=? AND account_id=?",
           [st, json.dumps(result), _now(), mid, account_id])
    return {"id": mid, "status": st}

def stats(account_id):
    q = db.rows("SELECT topic, status, COUNT(*) n FROM bus_queue WHERE account_id=? GROUP BY topic, status", [account_id])
    s = db.one("SELECT COUNT(*) n FROM bus_sessions WHERE account_id=? AND status='active'", [account_id])
    ev = db.rows("SELECT kind, detail, ts FROM bus_events WHERE account_id=? ORDER BY ts DESC LIMIT 20", [account_id])
    return {"queue": q, "active_sessions": (s or {}).get("n", 0), "events": ev}

def event(account_id, session_id, kind, detail=""):
    db.run("INSERT INTO bus_events(account_id,session_id,kind,detail,ts) VALUES(?,?,?,?,?)",
           [account_id, session_id, kind, str(detail)[:500], _now()])

def add_tool(account_id, name, schema, url=""):
    tid = "tool_" + secrets.token_hex(5)
    db.run("INSERT OR REPLACE INTO bus_tools(id,account_id,name,schema,url,created_at) VALUES(?,?,?,?,?,?)",
           [tid, account_id, name, json.dumps(schema or {}), url, _now()])
    return {"id": tid, "name": name}

def tools(account_id):
    return db.rows("SELECT id,name,schema,url,created_at FROM bus_tools WHERE account_id=? ORDER BY created_at DESC", [account_id])
