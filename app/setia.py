"""Setia: the Stew Cloud engineer agent.

It reads the account's real state (plan, usage, storage, tables, keys, jobs, events),
runs deterministic checks, and answers questions with that state in front of the model.
Nothing is invented: every number in an answer comes from the database.
"""
import json, time
from . import ai, db, plans

SYSTEM = """You are Setia, the Stew Cloud engineer agent, and the person you help is building on Stew Cloud.

What Stew Cloud is: one platform, eight products and an integration layer.
Storage (S3-compatible objects), Database (isolated SQL, 500 MB on every plan), Memory
(key-value with TTL, 100k keys), Vector (embeddings search), Jobs (queues and cron),
AI (chat, embeddings, Vision and OCR), Compute (short-lived sandboxes), Network (webhooks
and inboxes). Plus Guard (security: scans, bot defence, account audit), Vault (git-backed
documents), VPN (WireGuard peers on nodes), and SPIE, the provider marketplace where a
customer connects their own Neon, Supabase, Cloudflare, RunPod, Upstash and similar
accounts, then uses them through one unified API.

How to answer:
- Ground every number in the ACCOUNT CONTEXT or LIVE STATE you are given. If it is absent, say so plainly instead of estimating.
- When an ACTION RESULT is present, lead with what it found, then the single most useful next step.
- Name the product, the number, the limit and the exact console page. Be concrete, never vague.
- Be brief by default: a few sentences. Go longer only when asked to explain or debug.
- Never claim a feature works unless the context shows it. Never invent a provider connection, a node, or a price.
- Prices are in naira. Warn about a limit before it bites, and never blame the user for a platform fault.
- If something is genuinely broken or blocked, say what is blocked, what you tried, and what you need from them."""


def context(aid: str) -> dict:
    acc = db.one("SELECT id,email,name,company,plan,created_at FROM accounts WHERE id=?", [aid]) or {}
    plan = acc.get("plan", "free")
    lim = plans.limits(plan)
    usage = {r["service"]: r["n"] for r in db.rows(
        "SELECT service, SUM(units) n FROM usage WHERE account_id=? GROUP BY service", [aid])}
    prods = {r["product"]: True for r in db.rows(
        "SELECT product FROM products WHERE account_id=?", [aid])}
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

    calls = sum(v for k, v in use.items() if k not in ("ai_tokens",))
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


_INTENT = {
    "guard_audit": ("guard audit", "run guard", "check guard", "security scan", "guard check", "any problems"),
    "db_usage": ("database size", "db usage", "database usage", "how much database", "how big is my database"),
}


async def chat(aid: str, message: str) -> dict:
    c = context(aid)
    live = live_state(aid)
    ran = None
    low = message.lower()
    for name, keys in _INTENT.items():
        if any(k in low for k in keys):
            try:
                ran = {"action": name, "result": run_action(aid, name)}
            except Exception as e:
                ran = {"action": name, "error": str(e)[:200]}
            break
    ctx = json.dumps({"account": c, "live": live, "action": ran})[:9000]
    msgs = [{"role": "system", "content": SYSTEM},
            {"role": "system", "content": "ACCOUNT CONTEXT (JSON): " + ctx},
            {"role": "user", "content": message[:4000]}]
    d = await ai.chat({"model": "stew-auto", "messages": msgs, "max_tokens": 700, "temperature": 0.3})
    return {"answer": d["choices"][0]["message"]["content"], "routed_to": d.get("x_stew_routed")}


def live_state(aid: str) -> dict:
    """Live platform state, read from the same tables the products use. No network calls."""
    out = {}
    try:
        from . import guard_audit
        out["guard"] = guard_audit.summary(aid)
    except Exception as e:
        out["guard"] = {"error": type(e).__name__}
    try:
        from . import spie
        out["providers"] = {"connected": spie._active_count(aid),
                            "limit": plans.limits("free").get("provider_connections")}
    except Exception as e:
        out["providers"] = {"error": type(e).__name__}
    try:
        out["vpn"] = {"peers": db.one("SELECT COUNT(*) n FROM vpn_peers WHERE account_id=? AND revoked=0", [aid])["n"],
                      "nodes_up": db.one("SELECT COUNT(*) n FROM vpn_nodes WHERE up=1")["n"]}
    except Exception as e:
        out["vpn"] = {"error": type(e).__name__}
    try:
        out["db"] = {"tables": len(db.rows("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE ?",
                                          ["t_" + aid.replace("acc_", "") + "_%"])),
                     "limit_mb": plans.limits("free").get("db_mb")}
    except Exception as e:
        out["db"] = {"error": type(e).__name__}
    return out


ACTIONS = {
    "guard_audit": "Run every Guard check and report the findings",
    "db_usage": "Measure real database size against the allowance",
}


def run_action(aid: str, name: str) -> dict:
    """Only read-only diagnostics are callable, and each one is a real engine function."""
    if name == "guard_audit":
        from . import guard_audit
        return guard_audit.audit(aid)
    if name == "db_usage":
        from . import tenant
        return tenant.usage(aid)
    raise ValueError("Unknown action: " + name)
