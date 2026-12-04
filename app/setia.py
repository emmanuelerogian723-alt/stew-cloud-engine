"""Setia: the Stew Cloud engineer agent.

It reads the account's real state (plan, usage, storage, tables, keys, jobs, events),
runs deterministic checks, and answers questions with that state in front of the model.
Nothing is invented: every number in an answer comes from the database.
"""
import json, time
from . import ai, db, plans

SYSTEM = """You are Setia, the Stew Cloud engineer agent.
You help one customer at a time with their Stew Cloud account.
Rules:
- Answer only from the ACCOUNT CONTEXT you are given. If a number is not there, say you do not have it.
- Be concrete: name the product, the number, the limit, the next action.
- Prefer short answers: at most 6 sentences unless asked to explain deeply.
- You may suggest a console path such as Storage, Database, AI, Compute, Network, API keys.
- Never promise a feature that is not in the context. Say it is not available yet.
- Prices are in naira. Be warm but brief."""


def context(aid: str) -> dict:
    acc = db.one("SELECT id,email,name,company,plan,created_at FROM accounts WHERE id=?", [aid]) or {}
    plan = acc.get("plan", "free")
    lim = plans.limits(plan)
    day = int(time.time()) // 86400
    usage = {r["product"]: r["n"] for r in db.rows(
        "SELECT product, SUM(n) n FROM usage WHERE account_id=? AND day=? GROUP BY product", [aid, day])}
    prods = {r["product"]: bool(r["enabled"]) for r in db.rows(
        "SELECT product, enabled FROM products WHERE account_id=?", [aid])}
    files = db.one("SELECT COUNT(*) n, COALESCE(SUM(size),0) b FROM files WHERE account_id=?", [aid]) or {}
    keys = db.rows("SELECT id,label,scopes,created_at,expires_at FROM api_keys WHERE account_id=? AND revoked=0", [aid])
    jobs = db.rows("SELECT status, COUNT(*) n FROM jobs WHERE account_id=? GROUP BY status", [aid]) if _has_table("jobs") else []
    events = db.rows("SELECT kind, detail, ts FROM events WHERE account_id=? ORDER BY ts DESC LIMIT 12", [aid])
    tables = []
    try:
        tables = [r.get("name") for r in db.run(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").get("rows", [])]
    except Exception:
        tables = []
    return {"plan": plan, "plan_name": plans.PLANS[plan]["name"], "limits": lim, "usage_today": usage,
            "products": prods, "files": {"count": files.get("n", 0), "bytes": files.get("b", 0)},
            "keys": keys, "jobs": jobs, "recent_events": events, "account_age_days":
            round((time.time() - (acc.get("created_at") or time.time())) / 86400, 1)}


def _has_table(name: str) -> bool:
    try:
        db.one("SELECT 1 FROM %s LIMIT 1" % name)
        return True
    except Exception:
        return False


def diagnose(aid: str) -> dict:
    c = context(aid)
    lim, use = c["limits"], c["usage_today"]
    out = []

    def add(level, title, detail, fix):
        out.append({"level": level, "title": title, "detail": detail, "fix": fix})

    calls = sum(v for k, v in use.items() if k != "ai_tokens")
    if calls > lim["calls_day"] * 0.8:
        add("warn", "Daily calls nearly used", f"{calls} of {lim['calls_day']} used today.",
            "Upgrade the plan or cache responses on your side.")
    else:
        add("ok", "Call volume healthy", f"{calls} of {lim['calls_day']} used today.", "Nothing to do.")

    used_mb = c["files"]["bytes"] / (1024 * 1024)
    if used_mb > lim["storage_mb"] * 0.85:
        add("warn", "Storage filling up", f"{used_mb:.1f} MB of {lim['storage_mb']} MB used.",
            "Delete unused files in Storage or move to a bigger plan.")
    else:
        add("ok", "Storage within limits", f"{used_mb:.1f} MB of {lim['storage_mb']} MB used.", "Nothing to do.")

    off = [p for p, on in c["products"].items() if not on]
    if off:
        add("info", "Products switched off", "Off: " + ", ".join(off) + ".",
            "Turn on what you need in Products. Calls to an off product return 403.")

    now = int(time.time())
    expiring = [k for k in c["keys"] if k.get("expires_at") and 0 < k["expires_at"] - now < 7 * 86400]
    expired = [k for k in c["keys"] if k.get("expires_at") and k["expires_at"] < now]
    if expired:
        add("warn", "Expired keys still listed", f"{len(expired)} key(s) expired and no longer work.",
            "Create a fresh key in API keys and revoke the old one.")
    if expiring:
        add("info", "Keys expiring soon", f"{len(expiring)} key(s) expire within a week.",
            "Rotate them in API keys before they stop working.")

    if not c["keys"]:
        add("warn", "No API keys", "You cannot call any product without a key.",
            "Create one in API keys with the scopes you need.")

    failed = [j for j in c["jobs"] if j.get("status") == "failed"]
    if failed:
        add("warn", "Failed jobs", f"{failed[0]['n']} job(s) failed.",
            "Open Jobs and retry them. Repeated failures usually mean a bad payload.")

    if not out:
        add("ok", "All checks passed", "No problems found in this account.", "Nothing to do.")
    score = 100 - 18 * len([x for x in out if x["level"] == "warn"]) - 6 * len([x for x in out if x["level"] == "info"])
    return {"score": max(0, min(100, score)), "checks": out, "context": c}


async def chat(aid: str, message: str) -> dict:
    c = context(aid)
    msgs = [{"role": "system", "content": SYSTEM},
            {"role": "system", "content": "ACCOUNT CONTEXT (JSON): " + json.dumps(c)[:6000]},
            {"role": "user", "content": message[:4000]}]
    d = await ai.chat({"model": "stew-auto", "messages": msgs, "max_tokens": 700, "temperature": 0.3})
    return {"answer": d["choices"][0]["message"]["content"], "routed_to": d.get("x_stew_routed")}
