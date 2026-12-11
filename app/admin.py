"""MUTYINT admin: a separate control plane for the platform owner.

It is deliberately not part of the customer API. It has its own credentials, its own
session table with an expiry, its own audit trail, and it refuses to start serving if
the owner has not set a password. Every action that changes a customer is recorded with
who did it and what changed.
"""
import asyncio, hashlib, os, secrets, time
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from . import auth, db

router = APIRouter(prefix="/admin", tags=["admin"])
SESSION_TTL = 12 * 3600
ADMIN_EMAIL = (os.environ.get("STEW_ADMIN_EMAIL") or "").strip().lower()
ADMIN_HASH = (os.environ.get("STEW_ADMIN_PASSWORD_HASH") or "").strip()
_ATTEMPTS: dict[str, list[float]] = {}


def init():
    for sql in (
        "CREATE TABLE IF NOT EXISTS admin_sessions(token_hash TEXT PRIMARY KEY, email TEXT, created_at INTEGER, expires_at INTEGER, ip TEXT)",
        "CREATE TABLE IF NOT EXISTS admin_audit(id TEXT PRIMARY KEY, email TEXT, action TEXT, target TEXT, detail TEXT, at INTEGER)",
        "ALTER TABLE accounts ADD COLUMN status TEXT DEFAULT 'active'",
    ):
        try:
            db.run(sql)
        except Exception:
            pass


def _audit(email, action, target="", detail=""):
    db.run("INSERT INTO admin_audit(id,email,action,target,detail,at) VALUES(?,?,?,?,?,?)",
           ["aud_" + secrets.token_hex(8), email, action, target, detail[:500], int(time.time())])


def _token_hash(t):
    return hashlib.sha256(t.encode()).hexdigest()


def require_admin(request: Request) -> str:
    raw = (request.headers.get("authorization") or "").replace("Bearer ", "").strip()
    if not raw:
        raise HTTPException(401, "Admin sign-in required")
    row = db.one("SELECT email,expires_at FROM admin_sessions WHERE token_hash=?", [_token_hash(raw)])
    if not row or row["expires_at"] < time.time():
        raise HTTPException(401, "Admin session expired")
    return row["email"]


class LoginIn(BaseModel):
    email: str
    password: str


@router.post("/login")
async def login(b: LoginIn, request: Request):
    if not ADMIN_HASH:
        raise HTTPException(503, "Admin access is not configured")
    ip = request.client.host if request.client else "?"
    now = time.time()
    hits = [t for t in _ATTEMPTS.get(ip, []) if now - t < 900]
    if len(hits) >= 8:
        raise HTTPException(429, "Too many attempts. Try again in 15 minutes.")
    _ATTEMPTS[ip] = hits + [now]
    email = b.email.strip().lower()
    ok = email == ADMIN_EMAIL and auth.pw_verify(b.password, ADMIN_HASH)
    if not ok:
        _audit(email, "login_failed", ip)
        raise HTTPException(401, "Wrong email or password")
    token = "adm_" + secrets.token_urlsafe(32)
    db.run("INSERT INTO admin_sessions(token_hash,email,created_at,expires_at,ip) VALUES(?,?,?,?,?)",
           [_token_hash(token), email, int(now), int(now + SESSION_TTL), ip])
    _audit(email, "login", ip)
    return {"token": token, "email": email, "expires_at": int(now + SESSION_TTL)}


@router.post("/logout")
async def logout(request: Request, email: str = Depends(require_admin)):
    raw = (request.headers.get("authorization") or "").replace("Bearer ", "").strip()
    db.run("DELETE FROM admin_sessions WHERE token_hash=?", [_token_hash(raw)])
    _audit(email, "logout")
    return {"ok": True}


@router.get("/stats")
async def stats(email: str = Depends(require_admin)):
    def one(sql, args=None):
        try:
            return db.one(sql, args or []) or {}
        except Exception:
            return {}
    plans = {}
    for r in (db.rows("SELECT plan, COUNT(*) n FROM accounts GROUP BY plan") or []):
        plans[r["plan"] or "free"] = r["n"]
    return {
        "users": one("SELECT COUNT(*) n FROM accounts").get("n", 0),
        "suspended": one("SELECT COUNT(*) n FROM accounts WHERE status='suspended'").get("n", 0),
        "new_7d": one("SELECT COUNT(*) n FROM accounts WHERE created_at > ?", [int(time.time()) - 604800]).get("n", 0),
        "projects": one("SELECT COUNT(*) n FROM projects").get("n", 0),
        "paused_projects": one("SELECT COUNT(*) n FROM projects WHERE status='paused'").get("n", 0),
        "keys": one("SELECT COUNT(*) n FROM api_keys WHERE revoked=0").get("n", 0),
        "connections": one("SELECT COUNT(*) n FROM provider_connections WHERE revoked=0").get("n", 0),
        "calls_today": one("SELECT COUNT(*) n FROM usage WHERE ts > ?", [int(time.time()) - 86400]).get("n", 0),
        "plans": plans,
    }


@router.get("/users")
async def users(q: str = "", plan: str = "", status: str = "", page: int = 1, per: int = 25,
                email: str = Depends(require_admin)):
    where, args = ["1=1"], []
    if q:
        where.append("(email LIKE ? OR name LIKE ?)")
        args += ["%" + q + "%", "%" + q + "%"]
    if plan:
        where.append("plan=?"); args.append(plan)
    if status:
        where.append("COALESCE(status,'active')=?"); args.append(status)
    w = " AND ".join(where)
    per = max(1, min(100, per))
    off = (max(1, page) - 1) * per
    rows = db.rows("SELECT id,email,name,plan,COALESCE(status,'active') status,created_at FROM accounts WHERE "
                   + w + " ORDER BY created_at DESC LIMIT ? OFFSET ?", args + [per, off])
    total = (db.one("SELECT COUNT(*) n FROM accounts WHERE " + w, args) or {}).get("n", 0)
    for r in rows:
        aid = r["id"]
        r["projects"] = (db.one("SELECT COUNT(*) n FROM projects WHERE account_id=?", [aid]) or {}).get("n", 0)
        r["keys"] = (db.one("SELECT COUNT(*) n FROM api_keys WHERE account_id=? AND revoked=0", [aid]) or {}).get("n", 0)
    return {"users": rows, "total": total, "page": page, "per": per}


@router.get("/users/{uid}")
async def user_detail(uid: str, email: str = Depends(require_admin)):
    acc = db.one("SELECT id,email,name,plan,COALESCE(status,'active') status,created_at FROM accounts WHERE id=?", [uid])
    if not acc:
        raise HTTPException(404, "No such user")
    def rows(sql):
        try:
            return db.rows(sql, [uid]) or []
        except Exception:
            return []
    return {
        "account": acc,
        "projects": rows("SELECT id,name,slug,status,region,created_at FROM projects WHERE account_id=? ORDER BY created_at"),
        "keys": rows("SELECT id,label,prefix,scopes,revoked,created_at,last_used FROM api_keys WHERE account_id=? ORDER BY created_at DESC"),
        "connections": rows("SELECT id,provider,label,revoked,created_at FROM provider_connections WHERE account_id=? ORDER BY created_at DESC"),
        "files": (db.one("SELECT COUNT(*) n, COALESCE(SUM(size),0) b FROM files WHERE account_id=?", [uid]) or {}),
        "calls_7d": (db.one("SELECT COUNT(*) n FROM usage WHERE account_id=? AND ts > ?", [uid, int(time.time()) - 604800]) or {}).get("n", 0),
        "audit": rows("SELECT action,target,detail,at FROM admin_audit WHERE target=? ORDER BY at DESC LIMIT 20"),
    }


class ActionIn(BaseModel):
    action: str
    value: str = ""


@router.post("/users/{uid}/action")
async def user_action(uid: str, b: ActionIn, email: str = Depends(require_admin)):
    acc = db.one("SELECT id,email,plan FROM accounts WHERE id=?", [uid])
    if not acc:
        raise HTTPException(404, "No such user")
    a = b.action
    if a in ("suspend", "activate"):
        db.run("UPDATE accounts SET status=? WHERE id=?", ["suspended" if a == "suspend" else "active", uid])
        if a == "suspend":
            db.run("UPDATE api_keys SET revoked=1 WHERE account_id=?", [uid])
    elif a == "set_plan":
        if b.value not in ("free", "builder", "startup", "scale"):
            raise HTTPException(400, "Unknown plan")
        db.run("UPDATE accounts SET plan=? WHERE id=?", [b.value, uid])
    elif a == "revoke_keys":
        db.run("UPDATE api_keys SET revoked=1 WHERE account_id=?", [uid])
    elif a == "pause_projects":
        db.run("UPDATE projects SET status='paused' WHERE account_id=?", [uid])
    elif a == "delete":
        for sql in ("DELETE FROM api_keys WHERE account_id=?", "DELETE FROM projects WHERE account_id=?",
                    "DELETE FROM provider_connections WHERE account_id=?", "DELETE FROM accounts WHERE id=?"):
            try:
                db.run(sql, [uid])
            except Exception:
                pass
    else:
        raise HTTPException(400, "Unknown action")
    _audit(email, a, uid, b.value)
    return {"ok": True, "action": a, "user": acc["email"]}


@router.get("/audit")
async def audit(limit: int = 100, email: str = Depends(require_admin)):
    return {"events": db.rows("SELECT email,action,target,detail,at FROM admin_audit ORDER BY at DESC LIMIT ?",
                              [max(1, min(500, limit))]) or []}


# ───────────────────────── revenue intelligence
from fastapi.responses import PlainTextResponse

class CostIn(BaseModel):
    provider: str
    resource: str = "compute"
    amount_ngn: float
    period: str = ""
    note: str = ""
    currency: str = "NGN"

@router.get("/revenue")
async def revenue(days: int = 30, email: str = Depends(require_admin)):
    from . import money
    end = int(time.time()); start = end - max(1, min(days, 365)) * 86400
    return await asyncio.to_thread(money.revenue_range, start, end)

@router.get("/revenue.csv")
async def revenue_csv(days: int = 30, email: str = Depends(require_admin)):
    from . import money
    end = int(time.time()); start = end - max(1, min(days, 365)) * 86400
    d = await asyncio.to_thread(money.revenue_range, start, end)
    lines = ["metric,value_kobo"]
    for k in ("revenue_kobo", "deposits_kobo", "provider_cost_kobo", "gross_profit_kobo",
              "wallet_liability_kobo", "mrr_kobo", "arr_kobo", "arpu_kobo"):
        lines.append(f"{k},{d.get(k, 0)}")
    lines.append("")
    lines.append("product,revenue_kobo,charges")
    for r in d.get("by_product", []):
        lines.append(f"{r['product']},{r['kobo']},{r['charges']}")
    lines.append("")
    lines.append("provider,cost_kobo,records")
    for r in d.get("by_provider", []):
        lines.append(f"{r['provider']},{r['kobo']},{r['records']}")
    return PlainTextResponse("\n".join(lines), media_type="text/csv",
                             headers={"content-disposition": f'attachment; filename="stew-revenue-{days}d.csv"'})

@router.get("/provider-costs")
async def costs_list(email: str = Depends(require_admin)):
    from . import money
    return {"costs": await asyncio.to_thread(money.provider_costs)}

@router.post("/provider-costs")
async def costs_add(b: CostIn, email: str = Depends(require_admin)):
    from . import money
    return await asyncio.to_thread(money.add_provider_cost, b.provider, b.resource,
                                   int(round(b.amount_ngn * 100)), b.period, b.note, b.currency)
