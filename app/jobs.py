"""Stew Jobs: a durable queue with delays, retries and a built-in worker, all in one process."""
import asyncio, json, secrets, time, httpx
from . import db

def enqueue(aid, kind, payload, delay=0):
    jid = "job_" + secrets.token_hex(6)
    db.run("INSERT INTO jobs(id,account_id,kind,payload,status,run_at,created_at) VALUES(?,?,?,?,?,?,?)",
           [jid, aid, kind, json.dumps(payload), "queued", int(time.time()) + int(delay), int(time.time())])
    return jid

def get(aid, jid):
    r = db.one("SELECT id,kind,status,result,attempts,run_at FROM jobs WHERE id=? AND account_id=?", [jid, aid])
    if r and r.get("result"):
        try: r["result"] = json.loads(r["result"])
        except Exception: pass
    return r

def listing(aid, limit=50):
    return db.rows("SELECT id,kind,status,attempts,run_at FROM jobs WHERE account_id=? ORDER BY created_at DESC LIMIT ?", [aid, limit])

async def _exec(job):
    p = json.loads(job["payload"])
    if job["kind"] == "webhook":
        from . import network
        await asyncio.to_thread(network._check, p["url"])   # same SSRF guard as fetch
        async with httpx.AsyncClient(timeout=20) as c:
            r = await c.request(p.get("method", "POST"), p["url"], json=p.get("body"), headers=p.get("headers"))
            return {"status": r.status_code, "body": r.text[:500]}
    if job["kind"] == "email":
        from . import mail
        return await mail.send(p["to"], p["subject"], p["html"])
    if job["kind"] == "echo":
        return p
    raise ValueError(f"unknown job kind {job['kind']}")

async def worker():
    while True:
        try:
            due = db.rows("SELECT * FROM jobs WHERE status='queued' AND run_at<=? ORDER BY run_at LIMIT 5", [int(time.time())])
            for j in due:
                db.run("UPDATE jobs SET status='running', attempts=attempts+1 WHERE id=?", [j["id"]])
                try:
                    res = await _exec(j)
                    db.run("UPDATE jobs SET status='done', result=? WHERE id=?", [json.dumps(res), j["id"]])
                except Exception as e:
                    if j["attempts"] + 1 >= 3:
                        db.run("UPDATE jobs SET status='failed', result=? WHERE id=?",
                               [json.dumps({"error": str(e)[:300], "attempts": j["attempts"] + 1, "final": True}), j["id"]])
                    else:
                        db.run("UPDATE jobs SET status='queued', run_at=? WHERE id=?", [int(time.time()) + 30 * (j["attempts"] + 1), j["id"]])
        except Exception:
            pass
        await asyncio.sleep(3)
