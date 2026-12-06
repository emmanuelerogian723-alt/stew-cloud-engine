"""The console API: real accounts, real sign in, product subscriptions and one overview call."""
import asyncio, json, secrets, time
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, AliasChoices, Field
from . import auth, billing, db, mail, plans, storage

router = APIRouter()


def log_event(aid: str, kind: str, detail: str = ""):
    try:
        db.run("INSERT INTO events(account_id,kind,detail,ts) VALUES(?,?,?,?)",
               [aid, kind, detail[:300], int(time.time())])
    except Exception:
        pass


def enabled_products(aid: str) -> list:
    rows = db.rows("SELECT product, enabled_at, config FROM products WHERE account_id=?", [aid])
    return rows


# ───────────────────────── auth
class SignupIn(BaseModel):
    email: str = Field(..., min_length=5, max_length=160)
    password: str = Field(..., min_length=8, max_length=200)
    name: str = ""
    marketing: bool = True


class LoginIn(BaseModel):
    email: str
    password: str


@router.post("/v1/auth/signup")
async def signup(b: SignupIn, request: Request):
    if "@" not in b.email or "." not in b.email.split("@")[-1]:
        raise HTTPException(400, "Enter a valid email address")
    out = await asyncio.to_thread(auth.create_account, b.email, b.name, b.password, 1 if b.marketing else 0)
    token = await asyncio.to_thread(auth.new_session, out["account_id"], request.headers.get("user-agent", ""))
    log_event(out["account_id"], "signup", b.email)
    # every new account starts with every product on: the quickstart must work on the first call
    for pid in plans.PRODUCT_IDS:
        db.run("INSERT OR IGNORE INTO products(account_id,product,enabled_at,config) VALUES(?,?,?,?)",
               [out["account_id"], pid, int(time.time()), "{}"])
    asyncio.create_task(mail.send(b.email, "Welcome to Stew Cloud", mail.welcome(b.name, b.email)))
    return {**out, "token": token}


@router.post("/v1/auth/login")
async def login(b: LoginIn, request: Request):
    row = await asyncio.to_thread(auth.login, b.email, b.password)
    token = await asyncio.to_thread(auth.new_session, row["id"], request.headers.get("user-agent", ""))
    log_event(row["id"], "login", "")
    return {"token": token, "account": {"id": row["id"], "email": row["email"],
                                        "name": row.get("name"), "plan": row["plan"]}}


@router.post("/v1/auth/logout")
async def logout(request: Request):
    auth.drop_session(auth.bearer(request))
    return {"ok": True}


@router.get("/v1/auth/session")
async def session(request: Request, a=Depends(auth.console_account)):
    return {"account": _account(a), "limits": plans.limits(a["plan"]), "plan": plans.PLANS.get(a["plan"], plans.PLANS["free"])}


class PwIn(BaseModel):
    password: str = Field(..., min_length=8, max_length=200)


@router.post("/v1/auth/password")
async def change_password(b: PwIn, a=Depends(auth.console_account)):
    await asyncio.to_thread(auth.set_password, a["aid"], b.password)
    log_event(a["aid"], "password", "changed")
    return {"ok": True}


class PrefIn(BaseModel):
    marketing: bool = True


@router.post("/v1/auth/preferences")
async def preferences(b: PrefIn, a=Depends(auth.console_account)):
    db.run("UPDATE accounts SET marketing=? WHERE id=?", [1 if b.marketing else 0, a["aid"]])
    return {"marketing": b.marketing}


# ───────────────────────── public catalogue
@router.get("/v1/products")
def products():
    return plans.catalogue()


# ───────────────────────── console
def _account(a) -> dict:
    try:
        row = db.one("SELECT id,email,name,company,use_case,phone,plan,created_at,marketing,last_login FROM accounts WHERE id=?", [a["aid"]]) or {}
    except Exception:
        row = db.one("SELECT id,email,name,plan,created_at,marketing,last_login FROM accounts WHERE id=?", [a["aid"]]) or {}
    return {"id": a["aid"], "email": a["email"], "name": row.get("name"),
            "company": row.get("company"), "use_case": row.get("use_case"), "phone": row.get("phone"),
            "plan": a.get("plan") or row.get("plan") or "free",
            "created_at": row.get("created_at"), "marketing": row.get("marketing", 1)}


@router.get("/v1/console/overview")
async def overview(a=Depends(auth.console_account)):
    aid = a["aid"]
    day = auth.today()
    lim = plans.limits(a["plan"])

    by_service = db.rows("""SELECT service, COUNT(*) calls, COALESCE(SUM(units),0) units
                            FROM usage WHERE account_id=? AND day=? GROUP BY service""", [aid, day])
    used_map = {r["service"]: r for r in by_service}
    today_calls = sum(r["calls"] for r in by_service)

    series = db.rows("""SELECT day, COUNT(*) calls FROM usage WHERE account_id=?
                        GROUP BY day ORDER BY day DESC LIMIT 14""", [aid])
    series.reverse()

    mine = {r["product"]: r for r in await asyncio.to_thread(enabled_products, aid)}
    storage_stats = db.one("SELECT COUNT(*) files, COALESCE(SUM(size),0) bytes FROM files WHERE account_id=?", [aid]) or {}
    job_stats = {r["status"]: r["n"] for r in db.rows("SELECT status, COUNT(*) n FROM jobs WHERE account_id=? GROUP BY status", [aid])}
    keys = db.rows("SELECT id,label,prefix,scopes,revoked,created_at,last_used FROM api_keys WHERE account_id=? ORDER BY created_at DESC", [aid])

    cards = []
    for p in plans.PRODUCTS:
        pid = p["id"]
        u = used_map.get(pid, {})
        extra = {}
        if pid == "storage":
            extra = {"files": storage_stats.get("files", 0), "bytes": storage_stats.get("bytes", 0),
                     "limit_mb": lim["storage_mb"]}
        if pid == "database":
            extra = {"limit_rows": lim["db_rows"]}
        if pid == "vector":
            extra = {"limit_vectors": lim["vectors"]}
        if pid == "ai":
            month = db.one("""SELECT COALESCE(SUM(units),0) n FROM usage WHERE account_id=?
                              AND service='ai_tokens' AND day>=?""", [aid, day[:8] + "01"]) or {}
            extra = {"tokens_month": month.get("n", 0), "limit_tokens": lim["ai_tokens_month"]}
        if pid == "jobs":
            extra = {"queued": job_stats.get("queued", 0), "done": job_stats.get("done", 0),
                     "failed": job_stats.get("failed", 0), "limit": lim["jobs_month"]}
        if pid == "compute":
            secs = db.one("""SELECT COALESCE(SUM(units),0) n FROM usage WHERE account_id=?
                             AND service='compute' AND day=?""", [aid, day]) or {}
            extra = {"seconds_today": secs.get("n", 0), "limit_seconds": lim["compute_seconds_day"]}
        cards.append({**{k: p[k] for k in ("id", "name", "short", "tagline", "colour", "unit", "endpoint", "method")},
                      "enabled": pid in mine,
                      "enabled_at": (mine.get(pid) or {}).get("enabled_at"),
                      "calls_today": u.get("calls", 0), "units_today": round(u.get("units", 0), 2),
                      "usage": extra})

    # activity = console events plus real product calls, newest first
    events = db.rows("SELECT kind, detail, ts FROM events WHERE account_id=? ORDER BY ts DESC LIMIT 10", [aid])
    calls = db.rows("""SELECT service, COUNT(*) n, MAX(ts) ts FROM usage WHERE account_id=?
                       GROUP BY service ORDER BY ts DESC LIMIT 8""", [aid])
    merged = [{"kind": e["kind"], "detail": e["detail"], "ts": e["ts"]} for e in events]
    merged += [{"kind": f"{c['service']} call", "detail": f"{c['n']} today", "ts": c["ts"]} for c in calls]
    merged.sort(key=lambda x: x["ts"] or 0, reverse=True)
    activity = merged[:12]
    return {"account": _account(a), "plan": {"id": a["plan"], **plans.PLANS.get(a["plan"], plans.PLANS["free"])},
            "limits": lim, "usage": {"today_calls": today_calls, "limit_calls": lim["calls_day"],
                                     "by_service": by_service, "series": series},
            "products": cards, "keys": keys,
            "storage": {"files": storage_stats.get("files", 0), "bytes": storage_stats.get("bytes", 0)},
            "jobs": job_stats, "activity": activity,
            "onboarding": {"products_enabled": len(mine), "has_key": len([k for k in keys if not k["revoked"]]) > 0}}


@router.post("/v1/console/products/{pid}")
async def enable_product(pid: str, a=Depends(auth.console_account)):
    p = plans.product(pid)
    if not p:
        raise HTTPException(404, "No such product")
    db.run("INSERT OR IGNORE INTO products(account_id,product,enabled_at,config) VALUES(?,?,?,?)",
           [a["aid"], pid, int(time.time()), "{}"])
    log_event(a["aid"], "product_on", p["name"])
    asyncio.create_task(mail.send(a["email"], f"{p['name']} is live", mail.product_enabled(a.get("name") or "", a["email"], p["name"], p["endpoint"])))
    return {"product": pid, "enabled": True}


@router.delete("/v1/console/products/{pid}")
async def disable_product(pid: str, a=Depends(auth.console_account)):
    db.run("DELETE FROM products WHERE account_id=? AND product=?", [a["aid"], pid])
    log_event(a["aid"], "product_off", pid)
    return {"product": pid, "enabled": False}


@router.get("/v1/console/activity")
async def activity(days: int = 30, a=Depends(auth.console_account)):
    since = int(time.time()) - min(days, 90) * 86400
    return {"events": db.rows("SELECT kind,detail,ts FROM events WHERE account_id=? AND ts>=? ORDER BY ts DESC LIMIT 200",
                              [a["aid"], since])}


class KeyIn(BaseModel):
    model_config = {"extra": "forbid"}  # an unknown field must be a 422, never a master key

    label: str = Field(default="key", validation_alias=AliasChoices("label", "name"))
    scopes: list[str] | None = None
    product: str | None = None      # convenience alias for scopes=["ai"]
    expires_in_days: int | None = None

    def resolved_scopes(self) -> list[str]:
        if self.scopes:
            return self.scopes
        if self.product:
            return [self.product]
        return ["*"]
    expires_in_days: int = 0


@router.get("/v1/console/keys")
async def list_keys(a=Depends(auth.console_account)):
    rows = db.rows("SELECT id,label,prefix,scopes,revoked,created_at,expires_at,last_used FROM api_keys WHERE account_id=? ORDER BY created_at DESC", [a["aid"]])
    now = int(time.time())
    for r in rows:
        r["expired"] = bool(r.get("expires_at") and r["expires_at"] < now)
    return {"keys": rows}


@router.get("/v1/console/audit")
async def audit(days: int = 30, a=Depends(auth.console_account)):
    since = int(time.time()) - min(days, 90) * 86400
    return {"events": db.rows("SELECT kind,detail,ts FROM events WHERE account_id=? AND ts>=? ORDER BY ts DESC LIMIT 500",
                              [a["aid"], since])}


@router.post("/v1/console/keys")
async def make_key(b: KeyIn, a=Depends(auth.console_account)):
    scopes = b.resolved_scopes()
    bad = [s for s in scopes if s != "*" and s not in plans.PRODUCT_IDS]
    if bad:
        raise HTTPException(400, f"Unknown scope(s): {', '.join(bad)}")
    lim = plans.limits(a["plan"])["keys"]
    n = db.one("SELECT COUNT(*) n FROM api_keys WHERE account_id=? AND revoked=0", [a["aid"]])["n"]
    if n >= lim:
        raise HTTPException(402, f"Your {a['plan']} plan allows {lim} keys. Upgrade to add more.")
    out = await asyncio.to_thread(auth.mint_key, a["aid"], b.label, ",".join(scopes), b.expires_in_days or 0)
    log_event(a["aid"], "key_created", b.label)
    return out


@router.delete("/v1/console/keys/{kid}")
async def revoke_key(kid: str, a=Depends(auth.console_account)):
    db.run("UPDATE api_keys SET revoked=1 WHERE id=? AND account_id=?", [kid, a["aid"]])
    log_event(a["aid"], "key_revoked", kid)
    return {"revoked": kid}


class UpgradeIn(BaseModel):
    plan: str
    annual: bool = False


@router.post("/v1/console/upgrade")
async def upgrade(b: UpgradeIn, a=Depends(auth.console_account)):
    try:
        out = await billing.checkout({"aid": a["aid"], "email": a["email"]}, b.plan, b.annual)
    except RuntimeError as e:
        raise HTTPException(502, str(e))
    log_event(a["aid"], "checkout", f"{b.plan} {'annual' if b.annual else 'monthly'}")
    return out
