"""Stew Cloud engine. One API, one key, every service."""
import asyncio, json, os, re, time, secrets, hmac, hashlib, httpx
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, HTTPException, Request, UploadFile, File, Form, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse, StreamingResponse, PlainTextResponse
from pydantic import BaseModel, Field
from . import config, db, auth, storage, ai, memory, vector, jobs, mail, tenant, compute, network, plans, billing

START = time.time()

@asynccontextmanager
async def lifespan(app):
    try:
        await asyncio.to_thread(db.init)
        app.state.worker = asyncio.create_task(jobs.worker())
    except Exception as e:
        print("startup warning:", e)
    yield

app = FastAPI(title="Stew Cloud", version="1.0.0", lifespan=lifespan,
              description="One API for storage, database, compute, memory, AI, vector, jobs and network.")

# literal feature paths must be registered before /{id} routes
from .features import router as features_router  # noqa: E402
app.include_router(features_router)
from .stewcode_routes import router as code_router
app.include_router(code_router)
_BURST: dict = {}

def _burst_hit(key: str, per_sec: int = 25) -> bool:
    """Per-second burst guard, so one script cannot saturate the engine."""
    now = int(time.time())
    n = _BURST.get(key, 0) + 1
    _BURST[key] = n if n > 1 else 1
    if n == 1:
        asyncio.get_event_loop().call_later(1.0, lambda: _BURST.pop(key, None))
    return n <= per_sec


@app.middleware("http")
async def ratelimit_headers(request: Request, call_next):
    if request.url.path.startswith("/v1/"):
        who = request.headers.get("authorization", "")[-12:] or (request.client.host if request.client else "anon")
        if not _burst_hit(who):
            return JSONResponse({"error": "Too many requests", "detail": "Burst limit is 25 requests per second. Retry in a moment."},
                                status_code=429, headers={"Retry-After": "1"})
    response = await call_next(request)
    try:
        row = auth.current(request)
        lim = plans.limits(row["plan"])["calls_day"]
        used = db.one("SELECT COUNT(*) n FROM usage WHERE account_id=? AND day=?", [row["aid"], auth.today()])["n"]
        response.headers["X-RateLimit-Limit"] = str(lim)
        response.headers["X-RateLimit-Remaining"] = str(max(0, lim - used))
        response.headers["X-RateLimit-Reset"] = "midnight UTC"
    except Exception:
        pass
    return response


app.add_middleware(GZipMiddleware, minimum_size=800)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
                   expose_headers=["X-Stew-Ms", "X-RateLimit-Remaining"], max_age=86400)

@app.middleware("http")
async def timing(request: Request, call_next):
    t = time.perf_counter()
    resp = await call_next(request)
    resp.headers["X-Stew-Ms"] = f"{(time.perf_counter() - t) * 1000:.1f}"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return resp

@app.exception_handler(ValueError)
async def _ve(_, e): return JSONResponse({"error": str(e)}, 400)

@app.exception_handler(Exception)
async def _ex(_, e):
    print("ERR", type(e).__name__, str(e)[:200])
    return JSONResponse({"error": "Something went wrong on our side", "detail": str(e)[:160]}, 500)

# ───────────────────────── meta
@app.get("/")
def root():
    return {"name": "Stew Cloud", "docs": "/docs", "health": "/health", "mcp": "/mcp",
            "services": ["storage", "database", "compute", "memory", "ai", "vector", "jobs", "network"]}

@app.get("/health")
def health():
    return {"ok": True, "uptime_s": int(time.time() - START), "version": "1.0.0"}

@app.get("/v1/status")
async def status():
    async def probe(name, fn):
        t = time.perf_counter()
        try:
            await fn(); ok = True
        except Exception:
            ok = False
        return {"service": name, "ok": ok, "ms": round((time.perf_counter() - t) * 1000, 1)}
    checks = await asyncio.gather(
        probe("database", lambda: asyncio.to_thread(db.run, "SELECT 1")),
        probe("storage", lambda: asyncio.to_thread(storage.client().head_bucket, Bucket=config.R2_BUCKET)),
        probe("ai", lambda: asyncio.to_thread(lambda: __import__("httpx").get("https://api.groq.com/openai/v1/models", headers={"Authorization": f"Bearer {config.GROQ_KEY}"}, timeout=8).raise_for_status())),
    )
    return {"ok": all(c["ok"] for c in checks), "services": checks,
            "static": ["memory", "vector", "jobs", "compute", "network"]}

@app.get("/v1/pricing")
def pricing(): return plans.public()

# ───────────────────────── accounts + keys
class SignupIn(BaseModel):
    email: str = Field(..., min_length=5, max_length=160)
    name: str = ""

@app.post("/v1/signup")
async def signup(b: SignupIn, request: Request):
    if "@" not in b.email or "." not in b.email.split("@")[-1]:
        raise HTTPException(400, "Enter a valid email address")
    out = await asyncio.to_thread(auth.create_account, b.email, b.name)
    # every new account starts with every product on, or the first call fails with
    # "turned off" and the quickstart is a dead end
    for pid in plans.PRODUCT_IDS:
        db.run("INSERT OR IGNORE INTO products(account_id,product,enabled_at,config) VALUES(?,?,?,?)",
               [out["account_id"], pid, int(time.time()), "{}"])
    asyncio.create_task(mail.send(b.email, "Your Stew Cloud key",
        f"<p>Welcome to Stew Cloud.</p><p>Your API key was shown once on screen. Keep it safe.</p><p>Docs: {config.PUBLIC_URL}/docs</p>"))
    return out

class KeyIn(BaseModel):
    label: str = "key"
    scopes: list[str] = ["*"]

SERVICES = ["storage", "database", "compute", "memory", "ai", "vector", "jobs", "network"]

@app.post("/v1/keys")
async def make_key(b: KeyIn, a=Depends(auth.require("keys"))):
    lim = plans.limits(a["plan"])["keys"]
    n = db.one("SELECT COUNT(*) n FROM api_keys WHERE account_id=? AND revoked=0", [a["aid"]])["n"]
    if n >= lim: raise HTTPException(402, f"Your {a['plan']} plan allows {lim} keys. Upgrade to add more.")
    bad = [s for s in b.scopes if s != "*" and s not in SERVICES]
    if bad: raise HTTPException(400, f"Unknown scope(s): {', '.join(bad)}")
    return await asyncio.to_thread(auth.mint_key, a["aid"], b.label, ",".join(b.scopes))

@app.get("/v1/keys")
async def list_keys(a=Depends(auth.require("keys"))):
    return {"keys": db.rows("SELECT id,label,prefix,scopes,revoked,created_at,last_used FROM api_keys WHERE account_id=? ORDER BY created_at DESC", [a["aid"]])}

@app.delete("/v1/keys/{key_id}")
async def revoke(key_id: str, a=Depends(auth.require("keys"))):
    db.run("UPDATE api_keys SET revoked=1 WHERE id=? AND account_id=?", [key_id, a["aid"]])
    return {"revoked": key_id}

@app.get("/v1/me")
async def me(a=Depends(auth.any_key)):
    lim = plans.limits(a["plan"])
    day = auth.today()
    used = {r["service"]: r["n"] for r in db.rows("SELECT service, COUNT(*) n FROM usage WHERE account_id=? AND day=? GROUP BY service", [a["aid"], day])}
    return {"account_id": a["aid"], "email": a["email"], "plan": a["plan"], "limits": lim,
            "today": {"calls": sum(used.values()), "by_service": used},
            "storage_bytes": storage.used_bytes(a["aid"])}

@app.get("/v1/usage")
async def usage(days: int = 14, a=Depends(auth.any_key)):
    rows = db.rows("SELECT day, service, COUNT(*) calls, SUM(units) units FROM usage WHERE account_id=? GROUP BY day, service ORDER BY day DESC LIMIT ?", [a["aid"], min(days, 60) * 8])
    return {"usage": rows}

# ───────────────────────── storage
@app.post("/v1/storage/files")
async def upload(file: UploadFile = File(...), a=Depends(auth.require("storage"))):
    data = await file.read()
    cap = plans.limits(a["plan"])["storage_mb"] * 1024 * 1024
    if storage.used_bytes(a["aid"]) + len(data) > cap:
        raise HTTPException(402, "Storage allowance reached. Upgrade your plan or delete files.")
    out = await asyncio.to_thread(storage.put, a["aid"], file.filename or "file", data, file.content_type)
    auth.meter(a["aid"], "storage", len(data) / 1e6)
    return out

@app.get("/v1/storage/files")
async def files(a=Depends(auth.require("storage"))):
    auth.meter(a["aid"], "storage")
    return {"files": storage.listing(a["aid"]), "used_bytes": storage.used_bytes(a["aid"])}

@app.get("/v1/storage/files/{fid}/url")
async def file_url(fid: str, expires: int = 900, a=Depends(auth.require("storage"))):
    u = await asyncio.to_thread(storage.sign, a["aid"], fid, min(max(expires, 60), 86400))
    if not u: raise HTTPException(404, "File not found")
    auth.meter(a["aid"], "storage")
    return {"url": u, "expires_in": expires}

class PresignIn(BaseModel):
    name: str
    content_type: str = "application/octet-stream"

@app.post("/v1/storage/presign")
async def presign(b: PresignIn, a=Depends(auth.require("storage"))):
    auth.meter(a["aid"], "storage")
    return await asyncio.to_thread(storage.presign_upload, a["aid"], b.name, b.content_type)

@app.delete("/v1/storage/files/{fid}")
async def rm(fid: str, a=Depends(auth.require("storage"))):
    if not await asyncio.to_thread(storage.delete, a["aid"], fid): raise HTTPException(404, "File not found")
    return {"deleted": fid}



def _share_sig(fid: str, exp: int) -> str:
    return hmac.new((config.ADMIN_SECRET or "stew").encode(), f"{fid}|{exp}".encode(), hashlib.sha256).hexdigest()[:32]

class ShareIn(BaseModel):
    expires: int = 900

@app.post("/v1/storage/files/{fid}/share")
async def share(fid: str, b: ShareIn, a=Depends(auth.require("storage"))):
    """A short-lived public link served from our own domain, no provider host in it."""
    exp = int(time.time()) + min(max(b.expires, 60), 86400)
    return {"path": f"/v1/storage/files/{fid}/download?exp={exp}&sig={_share_sig(fid, exp)}",
            "expires_in": exp - int(time.time())}

@app.get("/v1/storage/files/{fid}/download")
async def download(fid: str, exp: int = 0, sig: str = "", a=Depends(auth.optional_key)):
    """Same file, served from our domain. Either a Stew key or a short-lived share link."""
    if sig:
        if exp < int(time.time()) or not hmac.compare_digest(sig, _share_sig(fid, exp)):
            raise HTTPException(401, "This link has expired")
        row = db.one("SELECT account_id FROM files WHERE id=?", [fid])
        if not row:
            raise HTTPException(404, "File not found")
        a = {"aid": row["account_id"]}
    got = await asyncio.to_thread(storage.open_stream, a["aid"], fid)
    if not got:
        raise HTTPException(404, "File not found")
    auth.meter(a["aid"], "storage")
    return StreamingResponse(got["body"], media_type=got["ctype"],
                             headers={"Content-Disposition": f'inline; filename="{got["name"]}"'})

# ───────────────────────── database
class SqlIn(BaseModel):
    sql: str
    args: list = []

@app.post("/v1/database/query")
async def sql(b: SqlIn, a=Depends(auth.require("database"))):
    try:
        limit = plans.limits(a["plan"]).get("db_mb")
        out = await asyncio.to_thread(tenant.execute, a["aid"], b.sql, b.args, limit)
    except Exception as e:
        msg = str(e).split("\n")[0]
        msg = re.sub(r"t_[a-z0-9]+_[a-z0-9_]+", "your table", msg)
        msg = re.sub(r"Some\(\"[^\"]*\"\)", "that token", msg)
        raise HTTPException(400, "SQL rejected: " + msg[:160])
    auth.meter(a["aid"], "database", max(1, len(out["rows"])))
    return out

class DbKeyIn(BaseModel):
    label: str = "database key"


@app.post("/v1/database/keys")
async def db_key(b: DbKeyIn, a=Depends(auth.require("keys"))):
    """A key that reaches this account's database and nothing else."""
    lim = plans.limits(a["plan"])["keys"]
    n = db.one("SELECT COUNT(*) n FROM api_keys WHERE account_id=? AND revoked=0", [a["aid"]])["n"]
    if n >= lim:
        raise HTTPException(402, "Your " + str(a["plan"]) + " plan allows " + str(lim) + " keys. Upgrade to add more.")
    return await asyncio.to_thread(auth.mint_key, a["aid"], b.label, "database")


@app.get("/v1/database/api")
async def db_api(a=Depends(auth.require("database"))):
    """How to reach this database from outside the console."""
    lim = plans.limits(a["plan"])
    return {"scope": "database", "auth": "Authorization: Bearer <database key>",
            "base": "https://stew-cloud-engine.onrender.com",
            "endpoints": ["POST /v1/database/query {sql,args}",
                           "GET /v1/database/tables",
                           "GET /v1/database/tables/{name}?limit=50&offset=0&q=",
                           "GET /v1/database/tables/{name}/schema",
                           "POST /v1/database/export {table}",
                           "GET /v1/database/usage"],
            "limits": {"db_mb": lim.get("db_mb"), "calls_day": lim.get("calls_day")}}


@app.get("/v1/database/tables")
async def tables(a=Depends(auth.require("database"))):
    auth.meter(a["aid"], "database")
    return {"tables": await asyncio.to_thread(tenant.tables, a["aid"])}

@app.get("/v1/database/usage")
async def db_usage(a=Depends(auth.require("database"))):
    """How much of the account's database allowance is really used."""
    u = await asyncio.to_thread(tenant.usage, a["aid"])
    limit = plans.limits(a["plan"]).get("db_mb") or 500
    auth.meter(a["aid"], "database")
    return {**u, "limit_mb": limit,
            "percent": round(min(100, u["mb"] / limit * 100), 1) if limit else 0,
            "full": u["mb"] >= limit}

# ───────────────────────── memory
class MemIn(BaseModel):
    value: object
    ttl: int | None = None

@app.put("/v1/memory/{key:path}")
async def mem_put(key: str, b: MemIn, a=Depends(auth.require("memory"))):
    await asyncio.to_thread(memory.put, a["aid"], key, b.value, b.ttl); auth.meter(a["aid"], "memory")
    return {"ok": True, "key": key}

@app.get("/v1/memory/{key:path}")
async def mem_get(key: str, a=Depends(auth.require("memory"))):
    v = await asyncio.to_thread(memory.get, a["aid"], key); auth.meter(a["aid"], "memory")
    if v is None: raise HTTPException(404, "Key not found or expired")
    return {"key": key, "value": v}

@app.delete("/v1/memory/{key:path}")
async def mem_del(key: str, a=Depends(auth.require("memory"))):
    await asyncio.to_thread(memory.delete, a["aid"], key); return {"deleted": key}

@app.get("/v1/memory")
async def mem_keys(prefix: str = "", a=Depends(auth.require("memory"))):
    return {"keys": await asyncio.to_thread(memory.keys, a["aid"], prefix)}

# ───────────────────────── vector
class VecItem(BaseModel):
    id: str | None = None
    text: str
    meta: dict = {}

class VecUp(BaseModel):
    collection: str
    items: list[VecItem]

class VecQ(BaseModel):
    collection: str
    query: str
    top_k: int = 5

@app.post("/v1/vector/upsert")
async def v_up(b: VecUp, a=Depends(auth.require("vector"))):
    if len(b.items) > 200: raise HTTPException(400, "Up to 200 items per call")
    n = await vector.upsert(a["aid"], b.collection, [i.model_dump() for i in b.items]); auth.meter(a["aid"], "vector", n)
    return {"upserted": n}

@app.post("/v1/vector/query")
async def v_q(b: VecQ, a=Depends(auth.require("vector"))):
    auth.meter(a["aid"], "vector")
    return {"matches": await vector.query(a["aid"], b.collection, b.query, min(b.top_k, 50))}

@app.get("/v1/vector/collections")
async def v_cols(a=Depends(auth.require("vector"))): return {"collections": vector.collections(a["aid"])}

# ───────────────────────── jobs
class JobIn(BaseModel):
    kind: str
    payload: dict
    delay: int = 0

@app.post("/v1/jobs")
async def job_new(b: JobIn, a=Depends(auth.require("jobs"))):
    if b.kind not in ("webhook", "email", "echo"): raise HTTPException(400, "kind must be webhook, email or echo")
    if b.kind == "webhook":
        url = (b.payload or {}).get("url") if isinstance(b.payload, dict) else None
        if not url:
            raise HTTPException(400, "A webhook job needs payload.url")
        try:
            await asyncio.to_thread(network._check, url)
        except Exception as e:
            raise HTTPException(400, f"Webhook URL rejected: {e}")
    auth.meter(a["aid"], "jobs")
    return {"id": jobs.enqueue(a["aid"], b.kind, b.payload, min(b.delay, 86400 * 7)), "status": "queued"}

@app.get("/v1/jobs")
async def job_list(a=Depends(auth.require("jobs"))): return {"jobs": jobs.listing(a["aid"])}

@app.get("/v1/jobs/{jid}")
async def job_get(jid: str, a=Depends(auth.require("jobs"))):
    j = jobs.get(a["aid"], jid)
    if not j: raise HTTPException(404, "Job not found")
    return j

# ───────────────────────── compute
class RunIn(BaseModel):
    language: str = "python"
    code: str
    stdin: str = ""
    timeout: int = 8
    network: bool = True   # sandbox egress is open by default; set false to run without network

@app.post("/v1/compute/run")
async def c_run(b: RunIn, a=Depends(auth.require("compute"))):
    auth.meter(a["aid"], "compute")
    return await compute.run(b.language, b.code, b.stdin, b.timeout, b.network)

# ───────────────────────── network
class FetchIn(BaseModel):
    url: str
    method: str = "GET"
    headers: dict | None = None
    body: object | None = None

@app.post("/v1/network/fetch")
async def n_fetch(b: FetchIn, a=Depends(auth.require("network"))):
    auth.meter(a["aid"], "network")
    try: return await network.fetch(b.url, b.method, b.headers, b.body)
    except network.Blocked as e: raise HTTPException(400, str(e))

@app.get("/v1/network/dns")
async def n_dns(name: str, a=Depends(auth.require("network"))):
    auth.meter(a["aid"], "network"); return await network.dns(name)

@app.post("/v1/network/inbox")
async def inbox_new(a=Depends(auth.require("network"))):
    iid = network.inbox_create(a["aid"]); auth.meter(a["aid"], "network")
    return {"id": iid, "url": f"{config.PUBLIC_URL}/hook/{iid}", "expires_in_days": 7}

@app.get("/v1/network/inbox/{iid}")
async def inbox_get(iid: str, a=Depends(auth.require("network"))):
    return {"messages": network.inbox_read(a["aid"], iid)}

@app.api_route("/hook/{iid}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def hook(iid: str, request: Request):
    body = (await request.body())[:20000].decode(errors="replace")
    ok = network.inbox_capture(iid, {"t": int(time.time()), "method": request.method, "query": dict(request.query_params),
                                     "headers": {k: v for k, v in list(request.headers.items())[:30]}, "body": body})
    if not ok: raise HTTPException(404, "Unknown inbox")
    return {"received": True}

# ───────────────────────── AI (OpenAI-compatible)
@app.get("/v1/models")
async def models(): return {"object": "list", "data": ai.MODELS}

@app.post("/v1/chat/completions")
async def chat(request: Request, a=Depends(auth.require("ai"))):
    body = await request.json()
    from . import gateway as _gw
    known = set(ai.ALIASES) | {m["id"] for m in ai.MODELS} | set(_gw.BY_ID)
    mid = body.get("model", "stew-auto")
    if mid not in known:
        raise HTTPException(400, f"Unknown model '{mid}'. Use one of: " + ", ".join(sorted(known)[:12]))
    cap = plans.limits(a["plan"])["ai_tokens_month"]
    used = db.one("SELECT COALESCE(SUM(units),0) n FROM usage WHERE account_id=? AND service='ai_tokens' AND day>=?", [a["aid"], auth.today()[:8] + "01"])["n"]
    if used >= cap: raise HTTPException(402, "Monthly AI token allowance reached. Upgrade your plan.")
    auth.meter(a["aid"], "ai")
    if body.get("stream"):
        return StreamingResponse(ai.stream(body), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
    try: d = await ai.chat(body)
    except RuntimeError as e: raise HTTPException(502, f"No model answered: {e}")
    auth.meter(a["aid"], "ai_tokens", (d.get("usage") or {}).get("total_tokens", 0))
    return d

@app.post("/v1/audio/transcriptions")
async def stt(file: UploadFile = File(...), a=Depends(auth.require("ai"))):
    auth.meter(a["aid"], "ai"); return await ai.transcribe(file.filename or "audio", await file.read())

class EmbIn(BaseModel):
    input: list[str] | str

@app.get("/v1/embeddings/info")
async def embeddings_info(try_load: bool = False, a=Depends(auth.any_key)):
    from . import embedder
    import asyncio as _a
    return await _a.to_thread(embedder.mode, try_load)


@app.post("/v1/embeddings")
async def embeddings(b: EmbIn, a=Depends(auth.require("ai"))):
    texts = [b.input] if isinstance(b.input, str) else b.input
    auth.meter(a["aid"], "ai")
    return {"object": "list", "data": [{"object": "embedding", "index": i, "embedding": e} for i, e in enumerate(await ai.embed(texts))], "model": "stew-embed-1"}

# ───────────────────────── billing
class CheckoutIn(BaseModel):
    plan: str
    annual: bool = False

@app.post("/v1/billing/checkout")
async def checkout(b: CheckoutIn, a=Depends(auth.require("keys"))):
    return await billing.checkout(a, b.plan, b.annual)

@app.post("/v1/billing/webhook")
async def pay_hook(request: Request):
    raw = await request.body()
    if not billing.verify_signature(raw, request.headers.get("x-paystack-signature", "")):
        raise HTTPException(401, "Bad signature")
    ev = json.loads(raw)
    if ev.get("event") == "charge.success":
        await billing.activate(ev["data"]["reference"])
    return {"ok": True}

@app.get("/v1/billing/verify/{ref}")
async def pay_verify(ref: str):
    r = await billing.activate(ref)
    if not r: raise HTTPException(404, "Payment not found or not successful")
    return r

# ───────────────────────── MCP (Claude Code, Cursor, Stew agents)
from .mcp import router as mcp_router
from .providers import router as providers_router
app.include_router(providers_router)

from .spie import router as spie_router
app.include_router(spie_router)

from .nango import router as nango_router
app.include_router(nango_router)

from .ollama import router as ollama_router
app.include_router(ollama_router)

from .projects import router as projects_router
app.include_router(projects_router)

from .admin import router as admin_router, init as admin_init
app.include_router(admin_router)
try:
    admin_init()
except Exception:
    pass

try:
    from . import dbfeatures as _dbf
    _dbf.init()
except Exception:
    pass
from .infra import router as infra_router
app.include_router(infra_router)

@app.on_event('startup')
async def _start_ops():
    asyncio.create_task(ops.loop())
from .gateway import router as gateway_router
app.include_router(gateway_router)
app.include_router(mcp_router)


# ───────────────────────── console (real accounts, sign in, products)
from .console import router as console_router
app.include_router(console_router)

BUILD = "2026-11-30.1"

@app.get("/v1/version")
def version():
    return {"name": "Stew Cloud", "version": "1.2.0", "build": BUILD,
            "products": plans.PRODUCT_IDS}

# ───────────────────────── operator endpoints (ADMIN_SECRET only)
def _admin(request: Request):
    if not config.ADMIN_SECRET or request.headers.get("x-admin-secret", "") != config.ADMIN_SECRET:
        raise HTTPException(401, "Operator secret required")

class CampaignIn(BaseModel):
    subject: str
    title: str
    body: str
    cta_label: str = "Open Stew Cloud"
    cta_url: str = "https://stew-cloud.vercel.app"
    dry_run: bool = False

@app.post("/v1/admin/campaign")
async def campaign(b: CampaignIn, request: Request):
    _admin(request)
    people = db.rows("SELECT email,name FROM accounts WHERE COALESCE(marketing,1)=1 ORDER BY created_at DESC LIMIT 5000")
    if b.dry_run:
        return {"would_send": len(people), "sample": [p["email"] for p in people[:5]]}
    sent, failed = 0, []
    for p in people:
        r = await mail.send(p["email"], b.subject, mail.marketing(p.get("name") or "", p["email"], b.title, b.body, b.cta_label, b.cta_url))
        if r.get("status", 200) < 400: sent += 1
        else: failed.append(p["email"])
    return {"sent": sent, "failed": len(failed), "failed_sample": failed[:5]}


@app.get("/v1/admin/capacity")
def capacity(request: Request):
    """What the platform can hold right now, in plain numbers."""
    _admin(request)
    accounts = db.one("SELECT COUNT(*) n FROM accounts")["n"]
    files = db.one("SELECT COUNT(*) n, COALESCE(SUM(size),0) b FROM files")
    by_plan = db.rows("SELECT plan, COUNT(*) n FROM accounts GROUP BY plan")
    committed = 0
    for r in by_plan:
        committed += r["n"] * plans.limits(r["plan"])["storage_mb"]
    quota_gb = float(os.environ.get("STORAGE_QUOTA_GB", "10"))
    quota = quota_gb * 1000
    return {"accounts": accounts, "plans": by_plan,
            "files": files["n"], "bytes_used": files["b"],
            "mb_used": round(files["b"] / 1e6, 2),
            "bucket_quota_mb": quota, "bucket_headroom_mb": round(quota - files["b"] / 1e6, 2),
            "committed_allowance_mb": committed,
            "free_accounts_at_full_quota": int(quota / plans.limits("free")["storage_mb"]),
            "build": BUILD}

@app.get("/v1/capacity")
def capacity_public():
    """Public, secret-free headline numbers for the landing page ticker."""
    try:
        accounts = db.one("SELECT COUNT(*) n FROM accounts")["n"]
        files = db.one("SELECT COUNT(*) n, COALESCE(SUM(size),0) b FROM files")
    except Exception:
        accounts, files = 0, {"n": 0, "b": 0}
    quota_gb = float(os.environ.get("STORAGE_QUOTA_GB", "10"))
    compute_slots = int(os.environ.get("COMPUTE_SLOTS", "2"))
    return {"accounts": accounts,
            "files": files["n"], "storage_used_gb": round(files["b"] / 1e9, 3),
            "storage_capacity_gb": quota_gb,
            "storage_headroom_gb": round(quota_gb - files["b"] / 1e9, 3),
            "compute_slots": compute_slots,
            "products": len(plans.PRODUCTS),
            "build": BUILD}


@app.get("/v1/admin/stats")
def admin_stats(request: Request):
    _admin(request)
    acc = db.one("SELECT COUNT(*) accounts FROM accounts")["accounts"]
    files = db.one("SELECT COUNT(*) files, COALESCE(SUM(size),0) bytes FROM files")
    prod = db.rows("SELECT product, COUNT(*) n FROM products GROUP BY product")
    plans_count = db.rows("SELECT plan, COUNT(*) n FROM accounts GROUP BY plan")
    return {"accounts": acc, "files": files["files"], "storage_bytes": files["bytes"],
            "products_enabled": prod, "plans": plans_count,
            "build": BUILD}



# ───────────────────────── Super Memory (agent brain)
from . import supermemory, net as netmod, workspace

class SuperRemember(BaseModel):
    namespace: str = "default"
    content: object
    tags: list[str] = []
    importance: float = 3
    ttl: int = 0

class SuperRecall(BaseModel):
    namespace: str = "default"
    query: str
    top_k: int = 5

@app.post("/v1/supermemory/remember")
async def sm_remember(b: SuperRemember, a=Depends(auth.require("memory"))):
    auth.meter(a["aid"], "memory")
    return await asyncio.to_thread(supermemory.remember, a["aid"], b.namespace, b.content, b.tags, b.importance, b.ttl)

@app.post("/v1/supermemory/recall")
async def sm_recall(b: SuperRecall, a=Depends(auth.require("memory"))):
    auth.meter(a["aid"], "memory")
    return {"matches": await asyncio.to_thread(supermemory.recall, a["aid"], b.namespace, b.query, min(b.top_k, 25))}

@app.get("/v1/supermemory/items")
async def sm_items(namespace: str = "", limit: int = 100, a=Depends(auth.require("memory"))):
    return {"items": await asyncio.to_thread(supermemory.listing, a["aid"], namespace, min(limit, 200))}

@app.get("/v1/supermemory/namespaces")
async def sm_ns(a=Depends(auth.require("memory"))):
    return {"namespaces": await asyncio.to_thread(supermemory.namespaces, a["aid"])}

@app.delete("/v1/supermemory/items/{mid}")
async def sm_forget(mid: str, a=Depends(auth.require("memory"))):
    await asyncio.to_thread(supermemory.forget, a["aid"], mid); return {"deleted": mid}

# ───────────────────────── Network
@app.get("/v1/network/dns")
async def net_dns(name: str, a=Depends(auth.require("network"))):
    auth.meter(a["aid"], "network"); return await asyncio.to_thread(netmod.dns, name)

@app.get("/v1/network/ip")
async def net_ip(request: Request, a=Depends(auth.require("network"))):
    auth.meter(a["aid"], "network")
    ip = (request.headers.get("x-forwarded-for") or request.client.host or "").split(",")[0].strip()
    return await asyncio.to_thread(netmod.ip_info, ip)

@app.get("/v1/network/check")
async def net_check(url: str, a=Depends(auth.require("network"))):
    auth.meter(a["aid"], "network"); return await asyncio.to_thread(netmod.check, url)

class FetchIn(BaseModel):
    url: str
    limit: int = 20000

@app.post("/v1/network/fetch")
async def net_fetch(b: FetchIn, a=Depends(auth.require("network"))):
    auth.meter(a["aid"], "network"); return await asyncio.to_thread(netmod.fetch, b.url, min(b.limit, 60000))

# ───────────────────────── Compute profiles
@app.get("/v1/compute/machines")
async def compute_machines(a=Depends(auth.require("compute"))):
    return {"machines": [
        {"id": "sandbox-xs", "name": "Sandbox XS", "cpu": "0.25 vCPU", "mem": "256 MB", "disk": "512 MB tmp", "timeout": 15, "languages": ["python", "javascript", "bash"], "status": "available"},
        {"id": "sandbox-sm", "name": "Sandbox SM", "cpu": "0.5 vCPU", "mem": "512 MB", "disk": "1 GB tmp", "timeout": 30, "languages": ["python", "javascript", "bash"], "status": "available"},
        {"id": "vm-small", "name": "Micro VM", "cpu": "1 vCPU", "mem": "1 GB", "disk": "10 GB", "timeout": 0, "languages": ["any"], "status": "waitlist"},
        {"id": "vc-desktop", "name": "Virtual Computer", "cpu": "2 vCPU", "mem": "4 GB", "disk": "40 GB", "timeout": 0, "languages": ["any"], "status": "waitlist"},
    ]}

# ───────────────────────── Database extras
@app.get("/v1/database/tables/{name}")
async def db_table(name: str, limit: int = 50, offset: int = 0, order: str = "", q: str = "",
                   a=Depends(auth.require("database"))):
    """One table: its schema and its rows, always inside this account's namespace."""
    tenant.check_egress(a["aid"], a["plan"])
    try:
        out = await asyncio.to_thread(tenant.browse, a["aid"], name, limit, offset, order, q)
        meta = await asyncio.to_thread(tenant.schema, a["aid"], name)
    except ValueError as e:
        raise HTTPException(404, str(e))
    auth.meter(a["aid"], "database")
    body = {**out, "schema": meta["columns"], "indexes": meta["indexes"]}
    tenant.add_egress(a["aid"], len(json.dumps(body, default=str)))
    return body


@app.get("/v1/database/tables/{name}/schema")
async def db_schema(name: str, a=Depends(auth.require("database"))):
    try:
        out = await asyncio.to_thread(tenant.schema, a["aid"], name)
    except ValueError as e:
        raise HTTPException(404, str(e))
    auth.meter(a["aid"], "database")
    return out

class ExportIn(BaseModel):
    table: str

@app.post("/v1/database/export")
async def db_export(b: ExportIn, a=Depends(auth.require("database"))):
    auth.meter(a["aid"], "database")
    csv_text = await asyncio.to_thread(tenant.export_csv, a["aid"], b.table)
    return PlainTextResponse(csv_text, media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="{b.table}.csv"'})



# ───────────────────────── network suite: resolver, ports, TLS, signed proxy
class ProxyIn(BaseModel):
    url: str
    expires: int = 900

@app.get("/v1/network/resolve")
async def net_resolve(name: str, type: str = "A", a=Depends(auth.require("network"))):
    auth.meter(a["aid"], "network")
    return await asyncio.to_thread(netmod.resolve, name, type)

@app.get("/v1/network/port")
async def net_port(host: str, port: int, a=Depends(auth.require("network"))):
    auth.meter(a["aid"], "network")
    return await asyncio.to_thread(netmod.port, host, port)

@app.get("/v1/network/tls")
async def net_tls(host: str, a=Depends(auth.require("network"))):
    auth.meter(a["aid"], "network")
    return await asyncio.to_thread(netmod.tls, host)

@app.post("/v1/network/proxy-token")
async def net_proxy_token(b: ProxyIn, a=Depends(auth.require("network"))):
    if not b.url.startswith(("http://", "https://")):
        raise HTTPException(400, "url must start with http:// or https://")
    exp = int(time.time()) + max(60, min(b.expires, 86400))
    sig = _share_sig("proxy:" + b.url, exp)
    return {"path": f"/v1/network/proxy?url={b.url}&exp={exp}&sig={sig}", "expires": exp}

@app.get("/v1/network/proxy")
async def net_proxy(url: str, exp: int, sig: str):
    if exp < int(time.time()):
        raise HTTPException(410, "This proxy link expired")
    if not hmac.compare_digest(sig, _share_sig("proxy:" + url, exp)):
        raise HTTPException(401, "Bad proxy signature")
    return await asyncio.to_thread(netmod.fetch, url)

# ───────────────────────── sandbox with a persistent workspace
class WsRun(BaseModel):
    language: str = "python"
    code: str
    stdin: str = ""
    timeout: int = 8

@app.post("/v1/compute/workspace/run")
async def ws_run(b: WsRun, a=Depends(auth.require("compute"))):
    auth.meter(a["aid"], "compute")
    return await workspace.run(a["aid"], b.language, b.code, b.stdin, b.timeout)

@app.get("/v1/compute/workspace")
async def ws_list(a=Depends(auth.require("compute"))):
    return {"files": await asyncio.to_thread(workspace.list_files, a["aid"])}

@app.delete("/v1/compute/workspace/{path:path}")
async def ws_del(path: str, a=Depends(auth.require("compute"))):
    return await asyncio.to_thread(workspace.delete, a["aid"], path)

# ───────────────────────── live monitor for the workspace
@app.get("/v1/console/monitor")
async def monitor(a=Depends(auth.console_account)):
    t0 = time.time()
    usage = db.rows("SELECT service, SUM(units) u FROM usage WHERE account_id=? AND day=? GROUP BY service",
                    [a["aid"], time.strftime("%Y-%m-%d")])
    db.one("SELECT 1 x")
    lat = round((time.time() - t0) * 1000, 1)
    files = db.one("SELECT COUNT(*) n, COALESCE(SUM(size),0) b FROM files WHERE account_id=?", [a["aid"]])
    jobs = db.rows("SELECT status, COUNT(*) n FROM jobs WHERE account_id=? GROUP BY status", [a["aid"]])
    keys = db.one("SELECT COUNT(*) n FROM api_keys WHERE account_id=? AND revoked=0", [a["aid"]])["n"]
    return {"at": int(time.time()), "db_latency_ms": lat,
            "services": {r["service"]: r["u"] for r in usage},
            "storage": {"files": files["n"], "bytes": files["b"]},
            "jobs": {r["status"]: r["n"] for r in jobs}, "keys": keys,
            "products": db.rows("SELECT product, enabled_at FROM products WHERE account_id=?", [a["aid"]]),
            "uptime_s": round(time.time() - START), "version": "1.2.0"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=config.PORT, workers=1, log_level="warning", access_log=False)

# ---------------------------------------------------------------- vault (GitHub as a database)
from .gitstore import router as vault_router
app.include_router(vault_router)

# ───────────────────────── vision: OCR and image understanding (inside Stew AI)
from .vision_routes import router as vision_router
app.include_router(vision_router)


@app.get("/v1/dashboard")
async def dashboard(a=Depends(auth.require("keys"))):
    """Everything the console needs in one fast call."""
    today_used = db.one("SELECT COUNT(*) n FROM usage WHERE account_id=? AND day=?",
                        [a["aid"], auth.today()])["n"]
    by_service = db.rows("""SELECT service, SUM(units) units FROM usage
                            WHERE account_id=? AND day=? GROUP BY service ORDER BY units DESC""",
                         [a["aid"], auth.today()])
    keys = db.rows("SELECT id,label,scopes,created_at,last_used,revoked FROM api_keys WHERE account_id=? ORDER BY created_at DESC", [a["aid"]])
    files = db.one("SELECT COUNT(*) n, COALESCE(SUM(size),0) b FROM files WHERE account_id=?", [a["aid"]])
    jobs = db.rows("SELECT status, COUNT(*) n FROM jobs WHERE account_id=? GROUP BY status", [a["aid"]])
    limit = plans.limits(a["plan"])
    return {"account": {"id": a["aid"], "email": a["email"], "plan": a["plan"]},
            "usage": {"today": today_used, "limit": limit["calls_day"], "by_service": by_service},
            "keys": keys, "storage": {"files": files["n"], "bytes": files["b"]},
            "jobs": jobs, "limits": limit, "engine": {"version": "1.1.0", "region": "fra"},
            "guard": guardaudit.summary(a["aid"])}

# ---------------------------------------------------------------- profile
from .profile import router as profile_router, ensure_columns
ensure_columns()
app.include_router(profile_router)

# ───────────────────────── media: image generation + OCR
from . import media as mediamod, setia as setiamod

class ImageIn(BaseModel):
    prompt: str
    size: str = "square"
    seed: int | None = None

@app.post("/v1/images/generations")
async def images(b: ImageIn, a=Depends(auth.require("ai"))):
    try:
        out = await mediamod.generate(b.prompt, b.size, b.seed)
    except ValueError as e:
        raise HTTPException(400, str(e))
    f = await asyncio.to_thread(storage.put, a["aid"], f"image-{int(time.time())}.jpg", out["bytes"], out["content_type"])
    auth.meter(a["aid"], "ai")
    exp = int(time.time()) + 3600
    return {"created": int(time.time()), "data": [{"url": f"/v1/storage/files/{f['id']}/download?exp={exp}&sig={_share_sig(f['id'], exp)}"}],
            "prompt": out["prompt"], "width": out["width"], "height": out["height"], "seed": out["seed"]}

class OcrIn(BaseModel):
    image_url: str = ""
    image_b64: str = ""

@app.post("/v1/ocr")
async def ocr(b: OcrIn, a=Depends(auth.require("ai"))):
    """Kept for existing callers. Now returns real OCR: engine, lines, boxes, confidence.

    Callers that only read `text` keep working. Anything that wants the structure can
    read `lines`, `table` and `markdown`, or call /v1/vision/read for the full shape.
    """
    from . import vision as visionmod
    if not b.image_url and not b.image_b64:
        raise HTTPException(400, "Send image_url or image_b64")
    try:
        out = (await visionmod.read_url(b.image_url) if b.image_url
               else await visionmod.read("image", visionmod._b64_to_bytes(b.image_b64)))
    except Exception as e:
        raise HTTPException(400, str(e))
    auth.meter(a["aid"], "ai")
    return {"text": out.get("text", ""), "engine": out.get("engine"),
            "degraded": bool(out.get("degraded")) and not out.get("text"), "lines": out.get("lines", []),
            "table": out.get("table"), "markdown": out.get("markdown"),
            "mean_confidence": (out.get("mean_confidence") or None),
            "summary": visionmod.summary(out)}

# ───────────────────────── Setia, the engineer agent
class SetiaIn(BaseModel):
    message: str

@app.post("/v1/setia/chat")
async def setia_chat(b: SetiaIn, a=Depends(auth.console_account)):
    try:
        return await setiamod.chat(a["aid"], b.message)
    except Exception as e:
        raise HTTPException(502, f"Setia could not answer: {e}")


@app.get("/v1/ai/providers")
async def ai_providers(a=Depends(auth.console_account)):
    """What the gateway can actually reach right now, with real model ids."""
    out = {"groq": [], "openrouter": [], "vision": []}
    async with httpx.AsyncClient(timeout=20) as c:
        if config.GROQ_KEY:
            r = await c.get("https://api.groq.com/openai/v1/models", headers={"Authorization": f"Bearer {config.GROQ_KEY}"})
            if r.status_code == 200:
                out["groq"] = sorted(m["id"] for m in r.json().get("data", []))
        if config.OPENROUTER_KEY:
            r = await c.get("https://openrouter.ai/api/v1/models")
            if r.status_code == 200:
                out["openrouter"] = sorted(m["id"] for m in r.json().get("data", []))[:200]
    out["vision"] = [m for m in out["groq"] + out["openrouter"]
                     if any(k in m.lower() for k in ("vision", "vl", "scout", "maverick", "llava", "pixtral"))]
    return out

@app.get("/v1/setia/diagnose")
async def setia_diag(a=Depends(auth.console_account)):
    return await asyncio.to_thread(setiamod.diagnose, a["aid"])

# ───────────────────────── infra: AWS node provisioning (honest checks first)
from . import cloudnodes as inframod

@app.get("/v1/infra/aws")
async def infra_aws(a=Depends(auth.require("network"))):
    return await asyncio.to_thread(inframod.check)

@app.get("/v1/infra/plan")
async def infra_plan(a=Depends(auth.require("network"))):
    return {"plan": inframod.plan(), "iam_policy": inframod.IAM_POLICY}

# ───────────────────────── connect the owner's AWS account
from . import awsconnect
from .providers import is_owner

class AwsConnectIn(BaseModel):
    access_key_id: str
    secret_access_key: str
    region: str = "eu-north-1"

@app.post("/v1/infra/aws/connect")
async def aws_connect(b: AwsConnectIn, a=Depends(auth.console_account)):
    if not is_owner(a):
        raise HTTPException(403, "Only the workspace owner can connect AWS")
    try:
        out = await asyncio.to_thread(awsconnect.save, a["aid"], b.access_key_id.strip(), b.secret_access_key.strip(), b.region)
    except Exception as e:
        raise HTTPException(400, f"AWS rejected these credentials: {str(e)[:200]}")
    from .console import log_event as _log
    _log(a["aid"], "aws_connect", out["aws_account"])
    return out

@app.get("/v1/infra/aws/status")
async def aws_status(a=Depends(auth.console_account)):
    return await asyncio.to_thread(awsconnect.status, a["aid"])

@app.delete("/v1/infra/aws")
async def aws_disconnect(a=Depends(auth.console_account)):
    if not is_owner(a):
        raise HTTPException(403, "Only the workspace owner can disconnect AWS")
    return await asyncio.to_thread(awsconnect.disconnect, a["aid"])

# ───────────────────────── Stew VPN (WireGuard control plane)
from . import vpn as vpnmod, vpn_nodes
from .providers import is_owner as _is_owner
from fastapi.responses import PlainTextResponse as _Plain, Response as _Resp

class VpnPeerIn(BaseModel):
    country: str
    device: str = "device"
    ttl_days: int = 30

class VpnNodeIn(BaseModel):
    country: str
    host: str
    port: int = 51820
    public_key: str = ""   # optional: the node agent reports its own key
    capacity: int = 200

@app.get("/v1/vpn/regions")
async def vpn_regions(a=Depends(auth.require("network"))):
    return {"regions": vpnmod.regions(a["plan"]), "devices": vpnmod.DEVICES.get(a["plan"], 1)}

@app.get("/v1/vpn/peers")
async def vpn_peers(a=Depends(auth.require("network"))):
    return {"peers": vpnmod.peers(a["aid"])}

@app.post("/v1/vpn/peers")
async def vpn_new_peer(b: VpnPeerIn, a=Depends(auth.require("network"))):
    try:
        out = await asyncio.to_thread(vpnmod.create_peer, a["aid"], a["plan"], b.country, b.device, b.ttl_days)
    except LookupError as e:
        raise HTTPException(409, str(e))
    except PermissionError as e:
        raise HTTPException(402, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))
    auth.meter(a["aid"], "network")
    return out

@app.delete("/v1/vpn/peers/{pid}")
async def vpn_del_peer(pid: str, a=Depends(auth.require("network"))):
    return await asyncio.to_thread(vpnmod.revoke, a["aid"], pid)

@app.get("/v1/vpn/peers/{pid}/config")
async def vpn_peer_config(pid: str, a=Depends(auth.require("network"))):
    try:
        txt = await asyncio.to_thread(vpnmod.config_text, a["aid"], pid)
    except LookupError as e:
        raise HTTPException(404, str(e))
    return _Plain(txt, media_type="text/plain")

@app.get("/v1/vpn/peers/{pid}/qr")
async def vpn_peer_qr(pid: str, a=Depends(auth.require("network"))):
    try:
        txt = await asyncio.to_thread(vpnmod.config_text, a["aid"], pid)
        svg = await asyncio.to_thread(vpnmod.qr_svg, txt)
    except LookupError as e:
        raise HTTPException(404, str(e))
    return _Resp(svg, media_type="image/svg+xml")

@app.get("/v1/vpn/nodes")
def vpn_node_list(refresh: bool = False, a=Depends(auth.console_account)):
    return vpn_nodes.nodes(refresh=refresh)

@app.post("/v1/vpn/nodes/{nid}/check")
def vpn_node_check(nid: str, a=Depends(auth.console_account)):
    try:
        return vpn_nodes.check_one(nid)
    except LookupError as e:
        raise HTTPException(404, str(e))

@app.post("/v1/vpn/nodes")
async def vpn_register_node(b: VpnNodeIn, a=Depends(auth.console_account)):
    if not _is_owner(a):
        raise HTTPException(403, "Owner only")
    try:
        return await asyncio.to_thread(vpnmod.register_node, b.country, b.host, b.port, b.public_key, b.capacity)
    except ValueError as e:
        raise HTTPException(400, str(e))

# ───────────────────────── Bus: runtime for AI agents
from . import bus as busmod

class BusSessionIn(BaseModel):
    agent: str = "agent"
    ttl: int = 3600
    meta: dict | None = None

class BusMsgIn(BaseModel):
    topic: str = "default"
    payload: dict | None = None
    session_id: str | None = None
    delay: int = 0

class BusLeaseIn(BaseModel):
    topic: str | None = None
    limit: int = 10
    timeout: int = 60

class BusAckIn(BaseModel):
    ok: bool = True
    result: dict | None = None

class BusToolIn(BaseModel):
    name: str
    schema: dict | None = None
    url: str = ""

@app.post("/v1/bus/sessions")
async def bus_start(b: BusSessionIn, a=Depends(auth.require("ai"))):
    return await asyncio.to_thread(busmod.start, a["aid"], b.agent, b.ttl, b.meta)

@app.get("/v1/bus/sessions")
async def bus_sessions(a=Depends(auth.require("ai"))):
    return {"sessions": await asyncio.to_thread(busmod.sessions, a["aid"])}

@app.post("/v1/bus/sessions/{sid}/heartbeat")
async def bus_beat(sid: str, a=Depends(auth.require("ai"))):
    try: return await asyncio.to_thread(busmod.heartbeat, a["aid"], sid)
    except ValueError as e: raise HTTPException(404, str(e))

@app.delete("/v1/bus/sessions/{sid}")
async def bus_end(sid: str, a=Depends(auth.require("ai"))):
    return await asyncio.to_thread(busmod.end, a["aid"], sid)

@app.post("/v1/bus/queue")
async def bus_push(b: BusMsgIn, a=Depends(auth.require("ai"))):
    return await asyncio.to_thread(busmod.enqueue, a["aid"], b.topic, b.payload, b.session_id, b.delay)

@app.post("/v1/bus/queue/lease")
async def bus_lease(b: BusLeaseIn, a=Depends(auth.require("ai"))):
    return await asyncio.to_thread(busmod.lease, a["aid"], b.topic, b.limit, b.timeout)

@app.post("/v1/bus/queue/{mid}/ack")
async def bus_ack(mid: str, b: BusAckIn, a=Depends(auth.require("ai"))):
    return await asyncio.to_thread(busmod.ack, a["aid"], mid, b.ok, b.result)

@app.get("/v1/bus/stats")
async def bus_stats(a=Depends(auth.require("ai"))):
    return await asyncio.to_thread(busmod.stats, a["aid"])

@app.post("/v1/bus/tools")
async def bus_tool(b: BusToolIn, a=Depends(auth.require("ai"))):
    return await asyncio.to_thread(busmod.add_tool, a["aid"], b.name, b.schema, b.url)

@app.get("/v1/bus/tools")
async def bus_tools(a=Depends(auth.require("ai"))):
    return {"tools": await asyncio.to_thread(busmod.tools, a["aid"])}

# ───────────────────────── missing pieces from the audit
@app.delete("/v1/jobs/{jid}")
async def job_cancel(jid: str, a=Depends(auth.require("jobs"))):
    row = db.one("SELECT id,status FROM jobs WHERE id=? AND account_id=?", [jid, a["aid"]])
    if not row:
        raise HTTPException(404, "No such job")
    if row["status"] in ("done", "failed"):
        raise HTTPException(409, f"Job is already {row['status']}")
    db.run("UPDATE jobs SET status='cancelled' WHERE id=? AND account_id=?", [jid, a["aid"]])
    return {"id": jid, "status": "cancelled"}

@app.delete("/v1/vector/collections/{name}")
async def collection_delete(name: str, a=Depends(auth.require("vector"))):
    db.run("DELETE FROM vectors WHERE account_id=? AND collection=?", [a["aid"], name])
    return {"deleted": name}

@app.get("/v1/keys")
async def list_keys(a=Depends(auth.any_key)):
    return {"keys": db.rows("SELECT id,label,prefix,scopes,revoked,created_at,expires_at,last_used FROM api_keys WHERE account_id=? ORDER BY created_at DESC", [a["aid"]])}

@app.get("/v1/compute/packages")
async def compute_packages(a=Depends(auth.require("compute"))):
    import importlib
    names = ["numpy", "requests", "bs4", "dateutil", "lxml", "httpx", "json", "re", "sqlite3", "csv", "math", "random"]
    out = []
    for n in names:
        try:
            importlib.import_module(n); out.append(n)
        except Exception:
            pass
    return {"preinstalled": out, "pip": "pip install is blocked on this node; use the preinstalled set or run code that needs nothing extra"}

# ───────────────────────── network engineering suite
from . import neteng

@app.get("/v1/network/email-auth")
async def net_email_auth(domain: str, a=Depends(auth.require("network"))):
    auth.meter(a["aid"], "network")
    return await asyncio.to_thread(neteng.email_auth, domain)

@app.get("/v1/network/rdap")
async def net_rdap(query: str, a=Depends(auth.require("network"))):
    auth.meter(a["aid"], "network")
    try: return await asyncio.to_thread(neteng.rdap, query)
    except ValueError as e: raise HTTPException(400, str(e))

@app.get("/v1/network/subnet")
async def net_subnet(cidr: str, a=Depends(auth.require("network"))):
    try: return await asyncio.to_thread(neteng.subnet, cidr)
    except ValueError as e: raise HTTPException(400, f"Not a valid CIDR: {e}")

@app.get("/v1/network/smtp")
async def net_smtp(host: str, port: int = 25, a=Depends(auth.require("network"))):
    auth.meter(a["aid"], "network")
    return await asyncio.to_thread(neteng.smtp_banner, host, port)

@app.get("/v1/network/ttfb")
async def net_ttfb(url: str, a=Depends(auth.require("network"))):
    auth.meter(a["aid"], "network")
    try: return await asyncio.to_thread(neteng.ttfb, url)
    except Exception as e: raise HTTPException(400, f"Could not measure: {str(e)[:120]}")

class BulkDnsIn(BaseModel):
    names: list[str]

@app.post("/v1/network/bulk-dns")
async def net_bulk(b: BulkDnsIn, a=Depends(auth.require("network"))):
    auth.meter(a["aid"], "network")
    return await asyncio.to_thread(neteng.bulk_dns, b.names)

@app.get("/v1/vpn/usage")
async def vpn_usage(a=Depends(auth.require("network"))):
    return await asyncio.to_thread(vpnmod.usage, a["aid"], a["plan"])

@app.get("/v1/vpn/how-to")
async def vpn_howto():
    return {"how_to": vpnmod.HOW_TO, "countries": [{"code": c["code"], "name": c["name"], "city": c["city"]} for c in vpnmod.COUNTRIES]}

# ───────────────────────── Stew Guard
from . import guard as guardmod, ops, reputation, guard_ai, guard_audit as guardaudit

class GuardCodeIn(BaseModel):
    code: str
    name: str = "snippet"

class GuardPkgIn(BaseModel):
    package: str
    version: str = ""
    ecosystem: str = "auto"

class GuardUrlIn(BaseModel):
    url: str

class GuardEventIn(BaseModel):
    kind: str
    severity: str = "medium"
    ip: str = ""
    path: str = ""
    detail: str = ""

class CaptchaIn(BaseModel):
    site_key: str
    origin: str = ""

class CaptchaVerifyIn(BaseModel):
    site_key: str
    challenge_id: str
    answer: str
    pow_nonce: str = ""
    signals: dict | None = None

class CaptchaConsumeIn(BaseModel):
    site_key: str
    pass_token: str
    origin: str = ""

class GuardOriginsIn(BaseModel):
    origins: list[str]

class GuardAiIn(BaseModel):
    code: str = ""
    name: str = "snippet"
    language: str = ""
    url: str = ""
    repo: str = ""

@app.post("/v1/guard/scan/ai")
async def guard_scan_ai(b: GuardAiIn, a=Depends(auth.require("ai"))):
    """AI security review of pasted code, or of code fetched from a link."""
    auth.meter(a["aid"], "ai")
    try:
        if b.code.strip():
            out = await asyncio.to_thread(guard_ai.review, b.code, b.name, b.language)
            return out
        target = b.repo or b.url
        if not target:
            raise HTTPException(400, "Send code, a repo URL, or a file URL")
        files = await asyncio.to_thread(guard_ai.fetch, target)
        results = []
        for f in files[:3]:
            try:
                r = await asyncio.to_thread(guard_ai.review, f["content"], f["path"])
                r.pop("ok", None)
                results.append(r)
            except RuntimeError as e:
                results.append({"name": f["path"], "summary": str(e), "findings": [], "score": None})
        return {"ok": True, "source": target, "files": results,
                "findings": sum(len(r.get("findings") or []) for r in results)}
    except LookupError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))
    except RuntimeError as e:
        raise HTTPException(502, str(e))

@app.post("/v1/guard/scan/upload")
async def guard_scan_upload(file: UploadFile = File(...), a=Depends(auth.require("ai"))):
    """Upload a source file and get the static scan plus an AI review."""
    auth.meter(a["aid"], "ai")
    raw = await file.read()
    if len(raw) > 400_000:
        raise HTTPException(413, "File is larger than 400 KB")
    try:
        code = raw.decode("utf-8", "replace")
    except Exception:
        raise HTTPException(400, "That file is not text")
    name = file.filename or "upload"
    static = await asyncio.to_thread(guardmod.scan_code, a["aid"], code, name)
    ai = None
    try:
        ai = await asyncio.to_thread(guard_ai.review, code, name)
        ai.pop("ok", None)
    except Exception as e:
        ai = {"summary": f"AI review unavailable: {type(e).__name__}", "findings": [], "score": None}
    return {"ok": True, "name": name, "static": static, "ai": ai}

@app.post("/v1/guard/audit")
async def guard_audit(a=Depends(auth.require("ai"))):
    """Run every Guard check against this account and return the findings."""
    out = await asyncio.to_thread(guardaudit.audit, a["aid"])
    auth.meter(a["aid"], "ai", 1)
    return out

@app.get("/v1/guard/findings")
async def guard_findings(all: int = 0, a=Depends(auth.require("ai"))):
    return {"findings": await asyncio.to_thread(guardaudit.findings, a["aid"], bool(all))}

@app.post("/v1/guard/findings/{fid}/resolve")
async def guard_resolve(fid: str, a=Depends(auth.require("ai"))):
    return await asyncio.to_thread(guardaudit.resolve, a["aid"], fid)

@app.get("/v1/guard/ai/status")
def guard_ai_status(a=Depends(auth.console_account)):
    return {"available": guard_ai.available(), "models": guard_ai.CHAIN}

@app.post("/v1/guard/scan/code")
async def guard_code(b: GuardCodeIn, a=Depends(auth.require("ai"))):
    auth.meter(a["aid"], "ai")
    return await asyncio.to_thread(guardmod.scan_code, a["aid"], b.code, b.name)

@app.post("/v1/guard/scan/package")
async def guard_pkg(b: GuardPkgIn, a=Depends(auth.require("ai"))):
    auth.meter(a["aid"], "ai")
    return await asyncio.to_thread(guardmod.scan_package, a["aid"], b.package, b.version, b.ecosystem)

@app.post("/v1/guard/scan/url")
async def guard_url(b: GuardUrlIn, a=Depends(auth.require("network"))):
    auth.meter(a["aid"], "network")
    return await asyncio.to_thread(guardmod.scan_url, a["aid"], b.url)

@app.post("/v1/guard/events")
async def guard_event(b: GuardEventIn, a=Depends(auth.require("ai"))):
    return await asyncio.to_thread(guardmod.record_event, a["aid"], b.kind, b.severity, b.ip, b.path, b.detail)

@app.get("/v1/guard/summary")
async def guard_summary(a=Depends(auth.console_account)):
    return await asyncio.to_thread(guardmod.summary, a["aid"])

@app.get("/v1/guard/site-key")
async def guard_site_key(a=Depends(auth.console_account)):
    return await asyncio.to_thread(guardmod.site_key, a["aid"])

def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for") or ""
    return (fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "")) or ""

def _origin_of(request: Request, given: str = "") -> str:
    return (given or request.headers.get("origin") or "").strip()

@app.post("/v1/guard/captcha/issue")
async def captcha_issue(b: CaptchaIn, request: Request):
    try:
        return await asyncio.to_thread(guardmod.captcha_issue, b.site_key,
                                       _origin_of(request, b.origin), _client_ip(request))
    except guardmod.RateLimited as e: raise HTTPException(429, str(e), headers={"Retry-After": "60"})
    except PermissionError as e: raise HTTPException(403, str(e))
    except ValueError as e: raise HTTPException(400, str(e))

@app.post("/v1/guard/captcha/verify")
async def captcha_verify(b: CaptchaVerifyIn, request: Request):
    try:
        sig = dict(b.signals or {})
        # the real request headers outrank whatever the page reports about itself
        sig["server"] = {"ua": request.headers.get("user-agent", ""),
                         "headers": {k.lower(): v for k, v in request.headers.items()}}
        return await asyncio.to_thread(guardmod.captcha_verify, b.site_key, b.challenge_id, b.answer,
                                       b.pow_nonce, sig, _origin_of(request), _client_ip(request))
    except guardmod.RateLimited as e: raise HTTPException(429, str(e), headers={"Retry-After": "60"})
    except PermissionError as e: raise HTTPException(403, str(e))
    except ValueError as e: raise HTTPException(400, str(e))

class IpBlockIn(BaseModel):
    ip: str
    reason: str = ""
    hours: int = 0

@app.get("/v1/guard/ip/blocks")
def guard_ip_blocks(a=Depends(auth.console_account)):
    return reputation.blocks(a["aid"])

@app.get("/v1/guard/ip/{ip}")
def guard_ip(ip: str, refresh: bool = False, a=Depends(auth.console_account)):
    return reputation.lookup(ip, refresh=refresh)

@app.post("/v1/guard/ip/block")
def guard_ip_block(b: IpBlockIn, a=Depends(auth.console_account)):
    try:
        return reputation.block(a["aid"], b.ip, b.reason, b.hours)
    except ValueError as e:
        raise HTTPException(400, str(e))

@app.delete("/v1/guard/ip/block/{ip}")
def guard_ip_unblock(ip: str, a=Depends(auth.console_account)):
    return reputation.unblock(a["aid"], ip)

@app.get("/v1/guard/threats")
def guard_threats(a=Depends(auth.console_account)):
    return reputation.threats(a["aid"])

@app.get("/v1/guard/events")
def guard_events_list(limit: int = 40, kind: str = "", a=Depends(auth.console_account)):
    sql = "SELECT kind, severity, ip, path, detail, ts FROM guard_events WHERE account_id=?"
    args = [a["aid"]]
    if kind:
        sql += " AND kind=?"
        args.append(kind)
    sql += " ORDER BY ts DESC LIMIT ?"
    args.append(max(1, min(200, limit)))
    return {"events": db.rows(sql, args)}

@app.post("/v1/guard/captcha/consume")
async def captcha_consume(b: CaptchaConsumeIn, request: Request):
    """A backend calls this to check a pass_token. Single use, server-side."""
    try:
        return await asyncio.to_thread(guardmod.captcha_consume, b.site_key, b.pass_token,
                                       _origin_of(request, b.origin), _client_ip(request))
    except guardmod.RateLimited as e: raise HTTPException(429, str(e), headers={"Retry-After": "60"})
    except PermissionError as e: raise HTTPException(403, str(e))
    except ValueError as e: raise HTTPException(400, str(e))

@app.get("/v1/guard/origins")
async def guard_origins_get(a=Depends(auth.console_account)):
    row = await asyncio.to_thread(guardmod._settings, (await asyncio.to_thread(guardmod.site_key, a["aid"]))["site_key"])
    return {"origins": row[1]}

@app.post("/v1/guard/origins")
async def guard_origins_set(b: GuardOriginsIn, a=Depends(auth.console_account)):
    return await asyncio.to_thread(guardmod.set_origins, a["aid"], b.origins)

# ───────────────────────── monitors, logs, backups
class MonIn(BaseModel):
    name: str
    url: str
    interval: int = 300

class LogIn(BaseModel):
    level: str = "info"
    message: str
    meta: dict | None = None

@app.post("/v1/monitors")
async def mon_add(b: MonIn, a=Depends(auth.require("network"))):
    return await asyncio.to_thread(ops.add_monitor, a["aid"], b.name, b.url, b.interval)

@app.get("/v1/monitors")
async def mon_list(a=Depends(auth.require("network"))):
    return {"monitors": await asyncio.to_thread(ops.monitors, a["aid"])}

@app.post("/v1/monitors/check")
async def mon_check(a=Depends(auth.require("network"))):
    return await ops.check_all(a["aid"])

@app.post("/v1/logs")
async def log_push(b: LogIn, a=Depends(auth.require("ai"))):
    return await asyncio.to_thread(ops.log, a["aid"], b.level, b.message, b.meta)

@app.get("/v1/logs")
async def log_list(level: str = "", q: str = "", limit: int = 100, a=Depends(auth.any_key)):
    return {"logs": await asyncio.to_thread(ops.logs, a["aid"], level, q, limit)}

@app.post("/v1/database/backups")
async def backup_now(a=Depends(auth.require("database"))):
    return await asyncio.to_thread(ops.backup, a["aid"])

@app.get("/v1/database/backups")
async def backup_list(a=Depends(auth.require("database"))):
    return {"backups": await asyncio.to_thread(ops.backups, a["aid"])}

class AlertIn(BaseModel):
    webhook: str

@app.post("/v1/monitors/{mid}/alert")
async def monitor_alert(mid: str, b: AlertIn, a=Depends(auth.require("network"))):
    if not b.webhook.startswith("https://"):
        raise HTTPException(400, "The alert webhook must be an https URL")
    return await asyncio.to_thread(ops.set_webhook, a["aid"], mid, b.webhook)

class DetectIn(BaseModel):
    ua: str = ""
    headers: dict = {}
    points: list = []
    duration_ms: float = 0

@app.post("/v1/guard/detect")
async def guard_detect(b: DetectIn, a=Depends(auth.require("network"))):
    out = guardmod.detect(b.model_dump())
    guardmod.record_event(a["aid"], f"detect:{out['verdict']}", "high" if out["verdict"] == "bot" else "low",
                          "", "", out["kind"] + " score " + str(out["score"]))
    return out


# ── database: schemas, vectors and egress ───────────────────────
@app.get("/v1/database/schemas")
async def db_schemas(a=Depends(auth.require("database"))):
    return {"schemas": await asyncio.to_thread(tenant.schemas, a["aid"]),
            "egress": {"used_mb": tenant.egress_mb(a["aid"]),
                       "limit_mb": plans.limits(a["plan"]).get("egress_mb")}}


class SimilarIn(BaseModel):
    column: str
    vector: list[float]
    limit: int = 10


@app.post("/v1/database/tables/{name}/similar")
async def db_similar(name: str, b: SimilarIn, a=Depends(auth.require("database"))):
    """Nearest rows by cosine similarity, exact over the table's own rows."""
    tenant.check_egress(a["aid"], a["plan"])
    try:
        out = await asyncio.to_thread(tenant.similar, a["aid"], name, b.column, b.vector, b.limit)
    except ValueError as e:
        raise HTTPException(404, str(e))
    auth.meter(a["aid"], "database")
    tenant.add_egress(a["aid"], len(json.dumps(out, default=str)))
    return out


# ───────────────────────── Stew Squeeze
@app.get("/v1/storage/squeeze")
async def squeeze_stats(a=Depends(auth.require("storage"))):
    """What deduplication and compression actually saved on this account."""
    from . import squeeze
    return await asyncio.to_thread(squeeze.stats, a["aid"])


# ───────────────────────── Database policies, changes, batch
class PolicyIn(BaseModel):
    table: str
    op: str
    allow: bool = True
    row_filter: str = ""


@app.get("/v1/database/policies")
async def list_policies(a=Depends(auth.require("database"))):
    from . import dbfeatures
    return {"policies": await asyncio.to_thread(dbfeatures.policies, a["aid"])}


@app.post("/v1/database/policies")
async def put_policy(b: PolicyIn, a=Depends(auth.require("database"))):
    from . import dbfeatures
    try:
        out = await asyncio.to_thread(dbfeatures.set_policy, a["aid"], b.table, b.op, b.allow, b.row_filter)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"policy": out}


@app.delete("/v1/database/policies")
async def drop_policy(table: str, op: str = "", a=Depends(auth.require("database"))):
    from . import dbfeatures
    await asyncio.to_thread(dbfeatures.clear_policy, a["aid"], table, op or None)
    return {"ok": True}


@app.get("/v1/database/changes")
async def db_changes(table: str = "", since: int = 0, limit: int = 50,
                     a=Depends(auth.require("database"))):
    from . import dbfeatures
    ev = await asyncio.to_thread(dbfeatures.changes, a["aid"], table, since, limit)
    return {"changes": ev, "now": int(time.time() * 1000)}


class BatchIn(BaseModel):
    statements: list[dict]


@app.post("/v1/database/batch")
async def db_batch(b: BatchIn, a=Depends(auth.require("database"))):
    """Many statements in one round trip, in order, stopping at the first error."""
    if len(b.statements) > 50:
        raise HTTPException(400, "A batch is limited to 50 statements")
    out = []
    for st in b.statements:
        sql = (st or {}).get("sql", "")
        try:
            out.append(await asyncio.to_thread(tenant.execute, a["aid"], sql, st.get("args")))
        except ValueError as e:
            out.append({"error": str(e)})
            break
    auth.meter(a["aid"], "database")
    return {"results": out, "count": len(out)}


# create the policy and change-feed tables on boot
try:
    from . import dbfeatures as _dbf
    _dbf.init()
except Exception:
    pass

@app.delete("/v1/console/keys/{key_id}/purge")
async def key_delete(key_id: str, a=Depends(auth.console_account)):
    row = db.one("SELECT id,revoked FROM api_keys WHERE id=? AND account_id=?", [key_id, a["aid"]])
    if not row:
        raise HTTPException(404, "No such key")
    if not row["revoked"]:
        raise HTTPException(409, "Revoke the key first, then delete it permanently")
    db.run("DELETE FROM api_keys WHERE id=? AND account_id=?", [key_id, a["aid"]])
    from .console import log_event as _log
    _log(a["aid"], "key_deleted", key_id)
    return {"deleted": key_id}

# ───────────────────────── billing: wallet, ledger, usage, invoices
from . import money

class DepositIn(BaseModel):
    amount_ngn: int

class RefIn(BaseModel):
    reference: str

class LimitIn(BaseModel):
    daily_ngn: int = 0
    monthly_ngn: int = 0

@app.get("/v1/billing/wallet")
async def wallet_get(a=Depends(auth.console_account)):
    w = await asyncio.to_thread(money._wallet, a["aid"])
    return {"balance_kobo": w["balance_kobo"], "balance_ngn": w["balance_kobo"] / 100,
            "auto_topup": w["auto_topup"], "plan": a["plan"],
            "limit": await asyncio.to_thread(money.spending_limit, a["aid"])}

@app.get("/v1/billing/wallet/transactions")
async def wallet_txs(a=Depends(auth.console_account)):
    return {"transactions": await asyncio.to_thread(money.transactions, a["aid"])}

@app.get("/v1/billing/ledger")
async def wallet_ledger(a=Depends(auth.console_account)):
    return {"entries": await asyncio.to_thread(money.ledger, a["aid"])}

@app.post("/v1/billing/wallet/deposit")
async def wallet_deposit(b: DepositIn, a=Depends(auth.console_account)):
    try:
        return await money.deposit(a, int(b.amount_ngn) * 100)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except RuntimeError as e:
        raise HTTPException(502, str(e))

@app.post("/v1/billing/wallet/verify")
async def wallet_verify(b: RefIn, a=Depends(auth.console_account)):
    out = await money.verify_deposit(b.reference)
    if not out:
        raise HTTPException(402, "Paystack has not confirmed this payment")
    return out

@app.get("/v1/billing/usage")
async def billing_usage(days: int = 30, a=Depends(auth.console_account)):
    return {"usage": await asyncio.to_thread(money.usage_by_product, a["aid"], days), "days": days}

@app.get("/v1/billing/invoices")
async def billing_invoices(a=Depends(auth.console_account)):
    return {"invoices": await asyncio.to_thread(money.invoices, a["aid"])}

@app.post("/v1/billing/invoices")
async def billing_invoice_new(a=Depends(auth.console_account)):
    return await asyncio.to_thread(money.invoice, a["aid"])

@app.get("/v1/billing/spend-limit")
async def billing_limit(a=Depends(auth.console_account)):
    return await asyncio.to_thread(money.spending_limit, a["aid"])

@app.post("/v1/billing/spend-limit")
async def billing_limit_set(b: LimitIn, a=Depends(auth.console_account)):
    return await asyncio.to_thread(money.set_limit, a["aid"], b.daily_ngn * 100, b.monthly_ngn * 100)

@app.get("/v1/admin/revenue")
async def admin_revenue(a=Depends(auth.console_account)):
    if not _is_owner(a):
        raise HTTPException(403, "Owner only")
    return await asyncio.to_thread(money.revenue)
