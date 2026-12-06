"""Ops the platform was missing: uptime monitors, app logs and database backups."""
import asyncio, json, secrets, time
import httpx
from . import db, storage, tenant

def init():
    for sql in (
        "CREATE TABLE IF NOT EXISTS monitors(id TEXT PRIMARY KEY, account_id TEXT, name TEXT, url TEXT, interval INTEGER DEFAULT 300, status TEXT DEFAULT 'pending', last_ms INTEGER, last_check INTEGER, fails INTEGER DEFAULT 0, created_at INTEGER, alert_webhook TEXT)",
        "CREATE TABLE IF NOT EXISTS app_logs(id INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT, level TEXT, message TEXT, meta TEXT, ts INTEGER)",
        "CREATE INDEX IF NOT EXISTS app_logs_acc ON app_logs(account_id, ts)",
    ):
        try: db.run(sql)
        except Exception: pass
for _sql in ("ALTER TABLE monitors ADD COLUMN alert_webhook TEXT",):
    try: db.run(_sql)
    except Exception: pass

def set_webhook(aid, mid, hook):
    db.run("UPDATE monitors SET alert_webhook=? WHERE id=? AND account_id=?", [hook, mid, aid])
    return {"id": mid, "alert_webhook": hook}

def add_monitor(aid, name, url, interval=300):
    mid = "mon_" + secrets.token_hex(5)
    db.run("INSERT INTO monitors(id,account_id,name,url,interval,created_at) VALUES(?,?,?,?,?,?)",
           [mid, aid, name[:60], url[:300], max(60, int(interval)), int(time.time())])
    return {"id": mid, "name": name, "url": url, "interval": interval}

def monitors(aid):
    return db.rows("SELECT id,name,url,interval,status,last_ms,last_check,fails FROM monitors WHERE account_id=? ORDER BY created_at DESC", [aid])

async def check_one(row):
    t0 = time.time()
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=True) as c:
            r = await c.get(row["url"], headers={"user-agent": "StewMonitor/1.0"})
        ok = 200 <= r.status_code < 400
        ms = round((time.time() - t0) * 1000)
        fails = 0 if ok else (row["fails"] or 0) + 1
        new = "up" if ok else "down"
        db.run("UPDATE monitors SET status=?, last_ms=?, last_check=?, fails=? WHERE id=?",
               [new, ms, int(time.time()), fails, row["id"]])
        if new != (row["status"] or "pending"):
            await _alert(row, new, r.status_code, ms)
        return {"id": row["id"], "status": "up" if ok else "down", "ms": ms, "code": r.status_code}
    except Exception as e:
        db.run("UPDATE monitors SET status='down', last_check=?, fails=COALESCE(fails,0)+1 WHERE id=?",
               [int(time.time()), row["id"]])
        return {"id": row["id"], "status": "down", "error": str(e)[:120]}

async def _alert(row, status, code, ms):
    """Tell the owner the moment a monitor changes state, by webhook if they set one."""
    hook = row.get("alert_webhook") if isinstance(row, dict) else None
    body = {"monitor": row["name"], "url": row["url"], "status": status,
            "code": code, "ms": ms, "at": int(time.time())}
    log(row["account_id"], "warn" if status == "down" else "info",
        f"monitor {row['name']} went {status}", body)
    if not hook:
        return
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            await c.post(hook, json=body)
    except Exception:
        pass

async def check_all(aid):
    rows = db.rows("SELECT * FROM monitors WHERE account_id=?", [aid])
    return {"results": [await check_one(r) for r in rows]}

async def loop():
    """Background prober: every 60 seconds, run whatever is due."""
    while True:
        try:
            now = int(time.time())
            for r in db.rows("SELECT * FROM monitors"):
                if now - (r["last_check"] or 0) >= (r["interval"] or 300):
                    await check_one(r)
        except Exception:
            pass
        await asyncio.sleep(60)

def log(aid, level, message, meta=None):
    db.run("INSERT INTO app_logs(account_id,level,message,meta,ts) VALUES(?,?,?,?,?)",
           [aid, (level or "info")[:10], str(message)[:2000], json.dumps(meta or {}), int(time.time())])
    return {"ok": True}

def logs(aid, level="", q="", limit=100):
    sql = "SELECT id,level,message,meta,ts FROM app_logs WHERE account_id=?"
    args = [aid]
    if level: sql += " AND level=?"; args.append(level)
    if q: sql += " AND message LIKE ?"; args.append("%" + q + "%")
    sql += " ORDER BY ts DESC LIMIT ?"; args.append(min(int(limit), 500))
    return db.rows(sql, args)

def backup(aid):
    """Dump every table the account owns into one JSON object and store it in R2."""
    out = {"account": aid, "at": int(time.time()), "tables": {}}
    for t in tenant.tables(aid):
        name = t if isinstance(t, str) else t.get("name")
        try:
            res = tenant.execute(aid, f'SELECT * FROM "{name}" LIMIT 5000')
            out["tables"][name] = res.get("rows", [])
        except Exception as e:
            out["tables"][name] = {"error": str(e)[:120]}
    blob = json.dumps(out).encode()
    f = storage.put(aid, f"backup-{int(time.time())}.json", blob, "application/json")
    return {"backup_id": f["id"], "bytes": len(blob), "tables": len(out["tables"])}

def backups(aid):
    rows = db.rows("SELECT id,name,size,created_at FROM files WHERE account_id=? AND name LIKE 'backup-%' ORDER BY created_at DESC", [aid])
    return rows
