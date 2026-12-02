"""Provider registry: one interface, real health checks, no invented status.

Every adapter reports what it actually observed, with the latency it measured.
A provider with no credentials is reported as `unconfigured`, never as healthy.
"""
import json, time, urllib.request, urllib.error
from fastapi import APIRouter, Depends, HTTPException
from . import auth, config, db

router = APIRouter()
_CACHE: dict[str, dict] = {}
TTL = 45


def _http(url: str, token: str, headers: dict | None = None, method: str = "GET", body: dict | None = None, timeout: int = 8):
    h = {"Authorization": f"Bearer {token}", "Accept": "application/json", "User-Agent": "StewCloud/1.0"}
    if headers:
        h.update(headers)
    data = json.dumps(body).encode() if body is not None else None
    if data:
        h["content-type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode() or "{}")


def _check_turso():
    t = time.time()
    row = db.one("SELECT COUNT(*) n FROM accounts") or {}
    tables = db.one("SELECT COUNT(*) n FROM sqlite_master WHERE type='table'") or {}
    return {"status": "operational", "detail": f"{tables.get('n', 0)} tables, {row.get('n', 0)} accounts",
            "latency_ms": int((time.time() - t) * 1000)}


def _check_r2():
    import boto3
    t = time.time()
    c = boto3.client("s3", endpoint_url=config.R2_ENDPOINT, aws_access_key_id=config.R2_ACCESS_KEY,
                     aws_secret_access_key=config.R2_SECRET, region_name="auto")
    c.head_bucket(Bucket=config.R2_BUCKET)
    objs = c.list_objects_v2(Bucket=config.R2_BUCKET, MaxKeys=1)
    return {"status": "operational", "detail": f"bucket {config.R2_BUCKET} reachable",
            "latency_ms": int((time.time() - t) * 1000)}


def _check_github():
    t = time.time()
    repo = config.GITHUB_VAULT_REPO
    d = _http(f"https://api.github.com/repos/{repo}", config.GITHUB_TOKEN)
    return {"status": "operational", "detail": f"{repo} ({'private' if d.get('private') else 'public'})",
            "latency_ms": int((time.time() - t) * 1000)}


def _check_groq():
    t = time.time()
    d = _http("https://api.groq.com/openai/v1/models", config.GROQ_KEY)
    return {"status": "operational", "detail": f"{len(d.get('data', []))} models served",
            "latency_ms": int((time.time() - t) * 1000)}


def _check_paystack():
    t = time.time()
    d = _http("https://api.paystack.co/balance", config.PAYSTACK_KEY)
    cur = (d.get("data") or [{}])[0].get("currency", "NGN")
    return {"status": "operational", "detail": f"settlement currency {cur}",
            "latency_ms": int((time.time() - t) * 1000)}


def _check_resend():
    t = time.time()
    d = _http("https://api.resend.com/domains", config.RESEND_KEY)
    return {"status": "operational", "detail": f"{len(d.get('data', []))} domains",
            "latency_ms": int((time.time() - t) * 1000)}


def _check_render():
    t = time.time()
    d = _http(f"https://api.render.com/v1/services/{config.RENDER_SERVICE_ID}", config.RENDER_KEY)
    s = d.get("service", d)
    state = "suspended" if str(s.get("suspended")).lower() == "suspended" else "active"
    return {"status": "operational", "detail": f"{s.get('name')} is {state}",
            "latency_ms": int((time.time() - t) * 1000)}


def _check_vercel():
    t = time.time()
    d = _http("https://api.vercel.com/v9/projects?limit=20", config.VERCEL_KEY)
    return {"status": "operational", "detail": f"{len(d.get('projects', []))} projects",
            "latency_ms": int((time.time() - t) * 1000)}


def _check_neon():
    t = time.time()
    d = _http("https://console.neon.tech/api/v2/projects", config.NEON_TOKEN)
    n = len(d.get("projects", []))
    return {"status": "operational", "detail": f"{n} project{'s' if n != 1 else ''} on Neon",
            "latency_ms": int((time.time() - t) * 1000)}


def _check_turso_platform():
    t = time.time()
    orgs = _http("https://api.turso.tech/v1/organizations", config.TURSO_PLATFORM)
    org = orgs[0]["slug"] if orgs else None
    dbs = _http(f"https://api.turso.tech/v1/organizations/{org}/databases", config.TURSO_PLATFORM) if org else {}
    n = len(dbs.get("databases", []))
    return {"status": "operational", "detail": f"org {org}, {n} database{'s' if n != 1 else ''}",
            "latency_ms": int((time.time() - t) * 1000)}


def _check_prisma():
    t = time.time()
    d = _http("https://api.prisma.io/v1/projects", config.PRISMA_TOKEN)
    items = d.get("data", d if isinstance(d, list) else [])
    return {"status": "operational", "detail": f"{len(items)} Prisma project{'s' if len(items) != 1 else ''}",
            "latency_ms": int((time.time() - t) * 1000)}


PROVIDERS = [
    {"id": "turso", "name": "Turso", "category": "database", "region": "global edge",
     "powers": ["database", "memory", "jobs", "vector"], "env": ["TURSO_DATABASE_URL", "TURSO_AUTH_TOKEN"],
     "configured": lambda: bool(config.TURSO_URL and config.TURSO_TOKEN), "check": _check_turso,
     "note": "libSQL over HTTPS. Holds accounts, keys, usage, jobs and vectors."},
    {"id": "cloudflare_r2", "name": "Cloudflare R2", "category": "object storage", "region": "auto",
     "powers": ["storage"], "env": ["R2_ENDPOINT", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "R2_BUCKET"],
     "configured": lambda: bool(config.R2_ENDPOINT and config.R2_ACCESS_KEY and config.R2_SECRET), "check": _check_r2,
     "note": "S3-compatible object storage with zero egress fees."},
    {"id": "github", "name": "GitHub", "category": "code and versioned data", "region": "global",
     "powers": ["vault"], "env": ["GITHUB_TOKEN", "GITHUB_VAULT_REPO"],
     "configured": lambda: bool(config.GITHUB_TOKEN and config.GITHUB_VAULT_REPO), "check": _check_github,
     "note": "Every vault write is a real commit, so history and diffs come free."},
    {"id": "groq", "name": "Groq", "category": "AI inference", "region": "us-east",
     "powers": ["ai"], "env": ["GROQ_API_KEY"],
     "configured": lambda: bool(config.GROQ_KEY), "check": _check_groq,
     "note": "Primary inference lane behind the OpenAI-compatible /v1/chat/completions."},
    {"id": "paystack", "name": "Paystack", "category": "billing", "region": "NG",
     "powers": ["billing"], "env": ["PAYSTACK_SECRET_KEY"],
     "configured": lambda: bool(config.PAYSTACK_KEY), "check": _check_paystack,
     "note": "Naira checkout and plan activation. Webhook must point at /v1/billing/webhook."},
    {"id": "resend", "name": "Resend", "category": "email", "region": "global",
     "powers": [], "env": ["RESEND_API_KEY"],
     "configured": lambda: bool(config.RESEND_KEY), "check": _check_resend,
     "note": "Transactional mail: welcome, receipts, key notices."},
    {"id": "render", "name": "Render", "category": "compute hosting", "region": "frankfurt",
     "powers": [], "env": ["RENDER_API_KEY", "RENDER_SERVICE_ID"],
     "configured": lambda: bool(config.RENDER_KEY and config.RENDER_SERVICE_ID), "check": _check_render,
     "note": "Runs the Stew Cloud engine itself. 512 MB, one worker, sleeps when idle."},
    {"id": "neon", "name": "Neon", "category": "managed Postgres", "region": "eu-central",
     "powers": [], "env": ["NEON_API_TOKEN"],
     "configured": lambda: bool(config.NEON_TOKEN), "check": _check_neon,
     "note": "Control-plane candidate for relational data. No project provisioned yet."},
    {"id": "turso_platform", "name": "Turso Platform", "category": "database control", "region": "global edge",
     "powers": [], "env": ["TURSO_API_TOKEN"],
     "configured": lambda: bool(config.TURSO_PLATFORM), "check": _check_turso_platform,
     "note": "Management API: create, fork and token databases without touching the data plane."},
    {"id": "prisma", "name": "Prisma", "category": "data access layer", "region": "global",
     "powers": [], "env": ["PRISMA_SERVICE_TOKEN"],
     "configured": lambda: bool(config.PRISMA_TOKEN), "check": _check_prisma,
     "note": "Schema and migration tooling over Postgres. Not a database by itself."},
    {"id": "vercel", "name": "Vercel", "category": "edge delivery", "region": "global edge",
     "powers": [], "env": ["VERCEL_TOKEN"],
     "configured": lambda: bool(config.VERCEL_KEY), "check": _check_vercel,
     "note": "Serves the site and console, and proxies /api to the engine."},
]


def _run(p: dict) -> dict:
    pid = p["id"]
    hit = _CACHE.get(pid)
    if hit and time.time() - hit["_at"] < TTL:
        return {k: v for k, v in hit.items() if k != "_at"}
    out = {"id": pid, "name": p["name"], "category": p["category"], "region": p["region"],
           "powers": p["powers"], "note": p["note"], "env": p["env"],
           "configured": bool(p["configured"]()), "checked_at": int(time.time())}
    if not out["configured"]:
        out.update(status="unconfigured", detail="Credentials not present on this deployment", latency_ms=None)
    else:
        try:
            out.update(p["check"]())
        except urllib.error.HTTPError as e:
            out.update(status="degraded", detail=f"provider returned {e.code}", latency_ms=None)
        except Exception as e:
            out.update(status="degraded", detail=f"{type(e).__name__}: {str(e)[:90]}", latency_ms=None)
    _CACHE[pid] = {**out, "_at": time.time()}
    return out


NEUTRAL = {
    "turso": ("Database", "database"), "cloudflare_r2": ("Object storage", "storage"),
    "github": ("Versioned documents", "vault"), "groq": ("AI inference", "ai"),
    "paystack": ("Billing", "billing"), "resend": ("Email", "email"),
    "render": ("API engine", "compute"), "neon": ("Relational database", "database"),
    "turso_platform": ("Database control", "database"), "prisma": ("Data tooling", "tooling"),
    "vercel": ("Edge delivery", "edge"),
}


def is_owner(a: dict) -> bool:
    return (a.get("email") or "").lower() in config.OWNER_EMAILS


def _mask(r: dict) -> dict:
    name, kind = NEUTRAL.get(r["id"], ("Service", "service"))
    return {"id": kind + "-" + r["id"][:2], "name": name, "category": kind, "region": "managed",
            "status": r["status"], "detail": "Responding" if r["status"] == "operational" else
            ("Not configured" if r["status"] == "unconfigured" else "Degraded"),
            "latency_ms": r["latency_ms"], "checked_at": r["checked_at"], "powers": [], "note": "", "env": []}


@router.get("/v1/providers")
def list_providers(a=Depends(auth.console_account)):
    items = [_run(p) for p in PROVIDERS]
    if not is_owner(a):
        items = [_mask(i) for i in items]
    live = sum(1 for i in items if i["status"] == "operational")
    return {"providers": items, "summary": {"total": len(items), "operational": live,
            "degraded": sum(1 for i in items if i["status"] == "degraded"),
            "unconfigured": sum(1 for i in items if i["status"] == "unconfigured"),
            "checked_at": int(time.time())}}


@router.post("/v1/providers/{pid}/check")
def check_provider(pid: str, a=Depends(auth.console_account)):
    p = next((x for x in PROVIDERS if x["id"] == pid), None)
    if not p:
        raise HTTPException(404, "No such provider")
    _CACHE.pop(pid, None)
    r = _run(p)
    return r if is_owner(a) else _mask(r)

@router.get("/v1/providers/public")
def public_providers():
    """Status-page view. Neutral labels only: no vendor names, regions or credentials."""
    items = [_mask(_run(p)) for p in PROVIDERS]
    ok = sum(1 for i in items if i["status"] == "operational")
    return {"providers": items, "operational": ok, "total": len(items), "checked_at": int(time.time())}
