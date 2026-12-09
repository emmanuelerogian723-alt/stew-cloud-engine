"""Stew Provider Integration Engine (SPIE).

Users connect their own third-party accounts. Stew Cloud never sees them as
operational until a live call to the provider's own API succeeds, and credentials
never leave the server: they are encrypted at rest, never returned by any endpoint,
and redacted from logs and errors.

Each provider declares the capabilities it really implements. Anything else raises
Unsupported instead of pretending to work.
"""
import base64, hashlib, ipaddress, json, re, secrets, socket, time
from urllib.parse import urlsplit
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from . import auth, config, db, plans

router = APIRouter()
VERSION = "spie/1.0"

# ── secrets at rest ─────────────────────────────────────────────
def _fernet():
    from cryptography.fernet import Fernet
    key = base64.urlsafe_b64encode(hashlib.sha256((config.ADMIN_SECRET or "stew-dev").encode()).digest())
    return Fernet(key)

def _enc(s: str) -> str: return _fernet().encrypt(s.encode()).decode()
def _dec(s: str) -> str: return _fernet().decrypt(s.encode()).decode()

def init():
    try:
        db.run("ALTER TABLE provider_connections ADD COLUMN auth_mode TEXT DEFAULT 'key'")
    except Exception:
        pass
    for sql in (
        "CREATE TABLE IF NOT EXISTS provider_connections(id TEXT PRIMARY KEY, account_id TEXT, provider TEXT, "
        "label TEXT, creds_enc TEXT, status TEXT, detail TEXT, last_check INTEGER, created_at INTEGER, "
        "revoked INTEGER DEFAULT 0, meta TEXT)",
        "CREATE TABLE IF NOT EXISTS provider_audit(id TEXT PRIMARY KEY, account_id TEXT, connection_id TEXT, "
        "provider TEXT, action TEXT, detail TEXT, ts INTEGER)",
        "CREATE INDEX IF NOT EXISTS spie_conn ON provider_connections(account_id, revoked)",
        "CREATE INDEX IF NOT EXISTS spie_audit ON provider_audit(account_id, ts)",
    ):
        try: db.run(sql)
        except Exception: pass
init()

# ── catalogue ───────────────────────────────────────────────────
# caps: what the unified API can actually do through this provider.
def P(pid, name, cat, auth_kind, fields, caps, docs, note=""):
    return {"id": pid, "name": name, "category": cat, "auth": auth_kind,
            "fields": fields, "caps": caps, "docs": docs, "note": note}

def F(key, label, secret=True, hint="", optional=False):
    return {"key": key, "label": label, "secret": secret, "hint": hint, "optional": optional}

CATALOG = [
    # databases
    P("neon", "Neon", "database", "api_key", [F("api_key", "Neon API key", hint="console.neon.tech, Account settings, API keys")],
      ["test", "discover"], "https://neon.tech/docs/manage/api-keys"),
    P("turso", "Turso", "database", "api_key", [F("api_key", "Turso platform token", hint="turso auth api-tokens")],
      ["test", "discover", "database.query"], "https://docs.turso.tech/api-reference"),
    P("supabase", "Supabase", "database", "api_key",
      [F("project_url", "Project URL", secret=False, hint="https://xxxx.supabase.co"), F("service_key", "Service role key")],
      ["test"], "https://supabase.com/docs/reference/api"),
    P("planetscale", "PlanetScale", "database", "api_key",
      [F("service_token_id", "Token ID"), F("service_token", "Token")],
      ["test"], "https://api-docs.planetscale.com/"),
    # storage
    P("r2", "Cloudflare R2", "storage", "s3",
      [F("account_id", "Account ID", secret=False), F("access_key_id", "Access key ID", secret=False),
       F("secret_access_key", "Secret access key")],
      ["test", "storage.list", "storage.get", "storage.put", "storage.delete"], "https://developers.cloudflare.com/r2/api/s3/"),
    P("s3", "Amazon S3", "storage", "s3",
      [F("access_key_id", "Access key ID", secret=False), F("secret_access_key", "Secret access key"),
       F("region", "Region", secret=False, hint="eu-north-1")],
      ["test", "storage.list", "storage.get", "storage.put", "storage.delete"], "https://docs.aws.amazon.com/s3/"),
    P("b2", "Backblaze B2", "storage", "basic",
      [F("key_id", "Key ID", secret=False), F("app_key", "Application key")],
      ["test", "discover"], "https://www.backblaze.com/apidocs/introduction-to-apis"),
    P("wasabi", "Wasabi", "storage", "s3",
      [F("access_key_id", "Access key", secret=False), F("secret_access_key", "Secret key"),
       F("region", "Region", secret=False, hint="eu-central-1")],
      ["test", "storage.list", "storage.get", "storage.put", "storage.delete"], "https://docs.wasabi.com/"),
    # cache and queues
    P("upstash", "Upstash Redis", "cache", "api_key",
      [F("rest_url", "REST URL", secret=False, hint="https://xxx.upstash.io"), F("rest_token", "REST token")],
      ["test", "cache.get", "cache.set", "cache.delete"], "https://upstash.com/docs/redis/features/restapi"),
    P("redis_cloud", "Redis Cloud", "cache", "api_key",
      [F("account_key", "Account key"), F("user_key", "User key")],
      ["test", "discover"], "https://redis.io/docs/latest/operate/rc/api/"),
    # ai
    P("groq", "Groq", "ai", "api_key", [F("api_key", "Groq API key")],
      ["test", "ai.chat"], "https://console.groq.com/docs/api-reference"),
    P("openrouter", "OpenRouter", "ai", "api_key", [F("api_key", "OpenRouter key")],
      ["test", "ai.chat", "usage"], "https://openrouter.ai/docs/api-reference/overview"),
    P("together", "Together AI", "ai", "api_key", [F("api_key", "Together API key")],
      ["test", "ai.chat"], "https://docs.together.ai/reference"),
    P("huggingface", "Hugging Face", "ai", "api_key", [F("token", "Access token", hint="huggingface.co/settings/tokens")],
      ["test", "discover"], "https://huggingface.co/docs/api-inference/"),
    # compute
    P("digitalocean", "DigitalOcean", "compute", "api_key", [F("token", "Personal access token")],
      ["test", "compute.list"], "https://docs.digitalocean.com/reference/api/"),
    P("hetzner", "Hetzner Cloud", "compute", "api_key", [F("token", "API token")],
      ["test", "compute.list"], "https://docs.hetzner.cloud/"),
    P("vultr", "Vultr", "compute", "api_key", [F("api_key", "API key")],
      ["test", "compute.list"], "https://www.vultr.com/api/"),
    P("runpod", "RunPod", "compute", "api_key", [F("api_key", "API key")],
      ["test", "compute.list"], "https://docs.runpod.io/reference/"),
    # email
    P("resend", "Resend", "email", "api_key", [F("api_key", "API key")],
      ["test", "discover"], "https://resend.com/docs/api-reference/introduction"),
    P("postmark", "Postmark", "email", "api_key", [F("server_token", "Server API token")],
      ["test"], "https://postmarkapp.com/developer/api/overview"),
    # search
    P("algolia", "Algolia", "search", "api_key",
      [F("app_id", "Application ID", secret=False), F("admin_key", "Admin API key")],
      ["test", "discover"], "https://www.algolia.com/doc/rest-api/search/"),
    P("typesense", "Typesense", "search", "api_key",
      [F("base_url", "Base URL", secret=False, hint="https://xxx.a1.typesense.net"), F("api_key", "API key")],
      ["test", "discover"], "https://typesense.org/docs/api/"),
    # monitoring and analytics
    P("sentry", "Sentry", "monitoring", "api_key", [F("auth_token", "Auth token")],
      ["test", "discover"], "https://docs.sentry.io/api/"),
    P("uptimerobot", "UptimeRobot", "monitoring", "api_key", [F("api_key", "Main API key")],
      ["test", "discover"], "https://uptimerobot.com/api/"),
    P("plausible", "Plausible", "analytics", "api_key",
      [F("api_key", "Stats API key"), F("site_id", "Site ID", secret=False)],
      ["test"], "https://plausible.io/docs/stats-api"),
]

BY_ID = {p["id"]: p for p in CATALOG}

# ── http with SSRF guard ────────────────────────────────────────
class ProviderError(Exception):
    def __init__(self, msg, code="provider_error", status=400):
        super().__init__(msg); self.code = code; self.status = status

class Unsupported(ProviderError):
    def __init__(self, msg): super().__init__(msg, "unsupported_operation", 400)

def _safe_url(url: str) -> str:
    """User-supplied provider URLs must be public https, or they are a probe into our network."""
    u = urlsplit(url or "")
    if u.scheme != "https": raise ProviderError("Provider URL must start with https", "bad_url")
    host = u.hostname or ""
    if not host or host in ("localhost",) or host.endswith((".internal", ".local")):
        raise ProviderError("That host is not reachable", "bad_url")
    try:
        for _f, _t, _p, _c, sa in socket.getaddrinfo(host, u.port or 443):
            ip = ipaddress.ip_address(sa[0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                raise ProviderError("Private and internal addresses are blocked", "bad_url")
    except socket.gaierror:
        raise ProviderError("Host does not resolve", "bad_url")
    return url

def _req(method, url, headers=None, body=None, timeout=12, user_url=False):
    if user_url: _safe_url(url)
    h = {"Accept": "application/json", "User-Agent": f"StewCloud/{VERSION}"}
    h.update(headers or {})
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False) as c:
            r = c.request(method, url, headers=h, json=body)
        try: data = r.json()
        except Exception: data = {"raw": r.text[:400]}
        return r.status_code, data
    except httpx.HTTPError as e:
        raise ProviderError(f"Could not reach the provider: {type(e).__name__}", "unreachable", 502)

def _why(status, data) -> str:
    msg = ""
    if isinstance(data, dict):
        for k in ("message", "error", "detail", "errors", "error_description"):
            v = data.get(k)
            if isinstance(v, str) and v: msg = v; break
            if isinstance(v, list) and v and isinstance(v[0], dict):
                msg = str(v[0].get("message") or v[0].get("detail") or ""); break
    msg = re.sub(r"\s+", " ", msg)[:160]
    if status in (401, 403): return f"The provider rejected the credentials ({status}). {msg}".strip()
    if status == 404: return f"The provider answered 404, check the URL or region. {msg}".strip()
    if status == 429: return "The provider rate-limited the check, try again shortly."
    return f"The provider answered {status}. {msg}".strip()

# ── probes: one live call per provider, real result only ────────
def _probe(method, url_t, headers_fn, detail_fn=None, body=None, user_url=False):
    def run(c):
        t = time.time()
        url = url_t.format(**c) if "{" in url_t else url_t
        st, data = _req(method, url, headers_fn(c), body, user_url=user_url)
        ms = int((time.time() - t) * 1000)
        if not (200 <= st < 300):
            return {"ok": False, "status_code": st, "detail": _why(st, data), "latency_ms": ms}
        detail = "Credentials accepted"
        if detail_fn:
            try: detail = detail_fn(data, c)
            except Exception: detail = "Credentials accepted"  # a parser must never fake a failure
        return {"ok": True, "status_code": st, "latency_ms": ms, "detail": detail}
    return run

def _bearer(c): return {"Authorization": f"Bearer {c.get('api_key') or c.get('token') or c.get('auth_token') or c.get('api_token')}"}

def _s3(provider):
    def run(c):
        import boto3
        t = time.time()
        kw = {"aws_access_key_id": c["access_key_id"], "aws_secret_access_key": c["secret_access_key"],
              "region_name": c.get("region") or ("auto" if provider == "r2" else "us-east-1")}
        if provider == "r2":
            kw["endpoint_url"] = f"https://{c['account_id']}.r2.cloudflarestorage.com"
        elif provider == "wasabi":
            kw["endpoint_url"] = f"https://s3.{c.get('region') or 'eu-central-1'}.wasabisys.com"
        try:
            cl = boto3.client("s3", **kw)
            names = [b["Name"] for b in cl.list_buckets().get("Buckets", [])]
        except Exception as e:  # noqa: BLE001
            code = getattr(e, "response", {}).get("Error", {}).get("Code", "")
            if code in ("InvalidAccessKeyId", "SignatureDoesNotMatch", "AccessDenied"):
                return {"ok": False, "detail": f"The provider rejected the credentials ({code}).", "latency_ms": int((time.time() - t) * 1000)}
            return {"ok": False, "detail": f"Could not reach the storage endpoint: {type(e).__name__}", "latency_ms": int((time.time() - t) * 1000)}
        return {"ok": True, "latency_ms": int((time.time() - t) * 1000),
                "detail": f"{len(names)} bucket{'s' if len(names) != 1 else ''} visible", "data": {"buckets": names}}
    return run

def _b2(c):
    t = time.time()
    basic = base64.b64encode(f"{c['key_id']}:{c['app_key']}".encode()).decode()
    st, data = _req("GET", "https://api.backblazeb2.com/b2api/v2/b2_authorize_account", {"Authorization": f"Basic {basic}"})
    ms = int((time.time() - t) * 1000)
    if not (200 <= st < 300): return {"ok": False, "status_code": st, "detail": _why(st, data), "latency_ms": ms}
    return {"ok": True, "status_code": st, "latency_ms": ms, "detail": "Account authorised"}

def _redis_cloud(c):
    t = time.time()
    st, data = _req("GET", "https://api.redislabs.com/v1/subscriptions",
                    {"x-api-key": c["account_key"], "x-api-secret-key": c["user_key"]})
    ms = int((time.time() - t) * 1000)
    if not (200 <= st < 300): return {"ok": False, "status_code": st, "detail": _why(st, data), "latency_ms": ms}
    subs = data.get("subscriptions") or []
    return {"ok": True, "status_code": st, "latency_ms": ms, "detail": f"{len(subs)} subscription{'s' if len(subs) != 1 else ''}"}

def _upstash_ping(c):
    t = time.time()
    base = c["rest_url"].rstrip("/")
    st, data = _req("POST", f"{base}/ping", {"Authorization": f"Bearer {c['rest_token']}"}, user_url=True)
    ms = int((time.time() - t) * 1000)
    if not (200 <= st < 300): return {"ok": False, "status_code": st, "detail": _why(st, data), "latency_ms": ms}
    if str(data.get("result", "")).upper() != "PONG":
        return {"ok": False, "status_code": st, "detail": "The endpoint answered, but not like Redis. Check the REST URL.", "latency_ms": ms}
    return {"ok": True, "status_code": st, "latency_ms": ms, "detail": "Redis answered PONG"}

def _uptimerobot(c):
    t = time.time()
    st, data = _req("POST", "https://api.uptimerobot.com/v2/getAccountDetails", {"content-type": "application/json"},
                    {"api_key": c["api_key"], "format": "json"})
    ms = int((time.time() - t) * 1000)
    if data.get("stat") != "ok": return {"ok": False, "status_code": st, "detail": _why(st, data), "latency_ms": ms}
    acc = data.get("account") or {}
    return {"ok": True, "status_code": st, "latency_ms": ms, "detail": f"{acc.get('monitor_limit', 0)} monitor limit, {acc.get('email', 'account ok')}"}

PROBES = {
    "neon": _probe("GET", "https://console.neon.tech/api/v2/projects", _bearer,
                   lambda d, c: f"{len(d.get('projects') or [])} project{'s' if len(d.get('projects') or []) != 1 else ''}"),
    "turso": _probe("GET", "https://api.turso.tech/v1/organizations", _bearer,
                    lambda d, c: f"{len(d if isinstance(d, list) else (d.get('organizations') or []))} organisation(s)"),
    "supabase": _probe("GET", "{project_url}/rest/v1/",
                       lambda c: {"apikey": c["service_key"], "Authorization": f"Bearer {c['service_key']}"},
                       lambda d, c: "Project answered on its REST endpoint", user_url=True),
    "planetscale": _probe("GET", "https://api.planetscale.com/v1/organizations",
                          lambda c: {"Authorization": f"{c['service_token_id']}:{c['service_token']}"},
                          lambda d, c: f"{len(d.get('data') or [])} organisation{'s' if len(d.get('data') or []) != 1 else ''}"),
    "r2": _s3("r2"), "s3": _s3("s3"), "wasabi": _s3("wasabi"),
    "b2": _b2, "redis_cloud": _redis_cloud, "upstash": _upstash_ping, "uptimerobot": _uptimerobot,
    "groq": _probe("GET", "https://api.groq.com/openai/v1/models", _bearer,
                   lambda d, c: f"{len(d.get('data') or [])} models served"),
    "openrouter": _probe("GET", "https://openrouter.ai/api/v1/key", _bearer,
                         lambda d, c: "Key valid" + (f", ${d['data'].get('limit')} limit" if isinstance(d.get("data"), dict) and d["data"].get("limit") else "")),
    "together": _probe("GET", "https://api.together.xyz/v1/models", _bearer,
                       lambda d, c: f"{len(d.get('data') or d if isinstance(d.get('data'), list) else [])} models listed"),
    "huggingface": _probe("GET", "https://huggingface.co/api/whoami-v2",
                          lambda c: {"Authorization": f"Bearer {c['token']}"},
                          lambda d, c: f"Signed in as {d.get('name') or d.get('fullname') or 'token holder'}"),
    "digitalocean": _probe("GET", "https://api.digitalocean.com/v2/account",
                           lambda c: {"Authorization": f"Bearer {c['token']}"},
                           lambda d, c: f"Account {(d.get('account') or {}).get('email', 'ok')}"),
    "hetzner": _probe("GET", "https://api.hetzner.cloud/v1/servers",
                      lambda c: {"Authorization": f"Bearer {c['token']}"},
                      lambda d, c: f"{len(d.get('servers') or [])} server{'s' if len(d.get('servers') or []) != 1 else ''}"),
    "vultr": _probe("GET", "https://api.vultr.com/v2/account",
                    lambda c: {"Authorization": f"Bearer {c['api_key']}"},
                    lambda d, c: f"Account {(d.get('account') or {}).get('email', 'ok')}"),
    "runpod": _probe("GET", "https://rest.runpod.io/v1/pods",
                     lambda c: {"Authorization": f"Bearer {c['api_key']}"},
                     lambda d, c: f"{len(d if isinstance(d, list) else d.get('data') or [])} pod{'s' if len(d if isinstance(d, list) else d.get('data') or []) != 1 else ''}"),
    "resend": _probe("GET", "https://api.resend.com/domains", _bearer,
                     lambda d, c: f"{len(d.get('data') or [])} domain{'s' if len(d.get('data') or []) != 1 else ''}"),
    "postmark": _probe("GET", "https://api.postmarkapp.com/server", lambda c: {"X-Api-Key": c["server_token"]},
                       lambda d, c: f"Server {d.get('Name') or 'ok'}"),
    "algolia": _probe("GET", "https://{app_id}-dsn.algolia.net/1/indexes",
                      lambda c: {"X-Algolia-Application-Id": c["app_id"], "X-Algolia-API-Key": c["admin_key"]},
                      lambda d, c: f"{len(d.get('items') or [])} index{'es' if len(d.get('items') or []) != 1 else ''}"),
    "typesense": _probe("GET", "{base_url}/collections", lambda c: {"X-TYPESENSE-API-KEY": c["api_key"]},
                        lambda d, c: f"{len(d if isinstance(d, list) else [])} collection{'s' if len(d if isinstance(d, list) else []) != 1 else ''}",
                        user_url=True),
    "sentry": _probe("GET", "https://sentry.io/api/0/projects/", _bearer,
                     lambda d, c: f"{len(d if isinstance(d, list) else [])} project{'s' if len(d if isinstance(d, list) else []) != 1 else ''}"),
    "plausible": _probe("GET", "https://plausible.io/api/v1/stats/aggregate?site_id={site_id}&period=day&metrics=visitors",
                        _bearer, lambda d, c: "Stats API answered"),
}

# ── connection lifecycle ────────────────────────────────────────
def _audit(aid, cid, provider, action, detail=""):
    try:
        db.run("INSERT INTO provider_audit(id,account_id,connection_id,provider,action,detail,ts) VALUES(?,?,?,?,?,?,?)",
               ["pa_" + secrets.token_hex(8), aid, cid or "", provider or "", action, (detail or "")[:400], int(time.time())])
    except Exception:
        pass

def _active(aid):
    return db.rows("SELECT * FROM provider_connections WHERE account_id=? AND revoked=0 ORDER BY created_at DESC", [aid])

def _limit(plan):
    return plans.limits(plan).get("provider_connections")

def _clean_creds(provider_id, creds: dict) -> dict:
    spec = BY_ID.get(provider_id)
    if not spec: raise ProviderError("Unknown provider", "unknown_provider", 404)
    out = {}
    for f in spec["fields"]:
        v = str((creds or {}).get(f["key"]) or "").strip()
        if not v and not f.get("optional"):
            raise ProviderError(f"{f['label']} is required", "missing_field")
        if v: out[f["key"]] = v
    return out

def connect(aid, plan, provider_id, label, creds, ip=""):
    provider_id = (provider_id or "").strip().lower()
    if provider_id not in BY_ID: raise ProviderError("Unknown provider", "unknown_provider", 404)
    if provider_id not in PROBES: raise ProviderError("This provider has no implemented connection test yet", "not_implemented", 501)
    cap = _limit(plan)
    if cap is not None and len(_active(aid)) >= cap:
        raise ProviderError(f"The {plan} plan allows {cap} connected providers. Disconnect one, or upgrade for more.",
                            "connection_limit", 403)
    clean = _clean_creds(provider_id, creds)
    res = PROBES[provider_id](clean)
    if not res.get("ok"):
        _audit(aid, "", provider_id, "connect_failed", res.get("detail", ""))
        raise ProviderError(res.get("detail") or "The provider rejected the credentials", "test_failed", 400)
    cid = "pc_" + secrets.token_hex(8)
    db.run("INSERT INTO provider_connections(id,account_id,provider,label,creds_enc,status,detail,last_check,created_at,revoked,meta) "
           "VALUES(?,?,?,?,?,?,?,?,?,0,?)",
           [cid, aid, provider_id, (label or BY_ID[provider_id]["name"])[:60], _enc(json.dumps(clean)),
            "operational", res.get("detail", "")[:300], int(time.time()), int(time.time()),
            json.dumps({"buckets": (res.get("data") or {}).get("buckets", [])})])
    _audit(aid, cid, provider_id, "connected", res.get("detail", ""))
    return {"id": cid, "provider": provider_id, "status": "operational", "detail": res.get("detail", "")}

def test(aid, cid):
    row = db.one("SELECT * FROM provider_connections WHERE id=? AND account_id=? AND revoked=0", [cid, aid])
    if not row: raise ProviderError("No such connection", "not_found", 404)
    creds = json.loads(_dec(row["creds_enc"]))
    res = PROBES[row["provider"]](creds)
    status = "operational" if res.get("ok") else "degraded"
    db.run("UPDATE provider_connections SET status=?, detail=?, last_check=? WHERE id=?",
           [status, (res.get("detail") or "")[:300], int(time.time()), cid])
    _audit(aid, cid, row["provider"], "tested", f"{status}: {res.get('detail', '')}")
    return {"id": cid, "status": status, "detail": res.get("detail", ""), "latency_ms": res.get("latency_ms")}

def rotate(aid, cid, creds):
    row = db.one("SELECT * FROM provider_connections WHERE id=? AND account_id=? AND revoked=0", [cid, aid])
    if not row: raise ProviderError("No such connection", "not_found", 404)
    clean = _clean_creds(row["provider"], creds)
    res = PROBES[row["provider"]](clean)
    if not res.get("ok"): raise ProviderError(res.get("detail") or "New credentials failed the test", "test_failed", 400)
    db.run("UPDATE provider_connections SET creds_enc=?, status='operational', detail=?, last_check=? WHERE id=?",
           [_enc(json.dumps(clean)), res.get("detail", "")[:300], int(time.time()), cid])
    _audit(aid, cid, row["provider"], "rotated", res.get("detail", ""))
    return {"id": cid, "status": "operational", "detail": res.get("detail", "")}

def disconnect(aid, cid):
    row = db.one("SELECT * FROM provider_connections WHERE id=? AND account_id=? AND revoked=0", [cid, aid])
    if not row: raise ProviderError("No such connection", "not_found", 404)
    # credentials are destroyed, not just flagged: the encrypted blob is overwritten
    db.run("UPDATE provider_connections SET revoked=1, creds_enc='', status='revoked' WHERE id=?", [cid])
    _audit(aid, cid, row["provider"], "disconnected", "credentials destroyed")
    return {"id": cid, "status": "revoked"}

def connections(aid):
    out = []
    for r in db.rows("SELECT * FROM provider_connections WHERE account_id=? ORDER BY created_at DESC", [aid]):
        spec = BY_ID.get(r["provider"], {})
        out.append({"id": r["id"], "provider": r["provider"], "name": spec.get("name", r["provider"]),
                    "category": spec.get("category", ""), "label": r["label"], "status": r["status"],
                    "detail": r["detail"], "caps": spec.get("caps", []), "last_check": r["last_check"],
                    "created_at": r["created_at"], "revoked": bool(r["revoked"])})
    return out

def catalog(aid, plan):
    have = {r["provider"] for r in _active(aid)}
    cap = _limit(plan)
    items = []
    for p in CATALOG:
        items.append({**{k: v for k, v in p.items() if k != "fields"},
                      "fields": [{k: v for k, v in f.items() if k != "secret"} | {"secret": f["secret"]} for f in p["fields"]],
                      "connected": p["id"] in have, "tested": p["id"] in PROBES})
    return {"providers": items, "limit": cap, "used": len(have),
            "note": "A provider appears here only if its connection test is implemented. Credentials are tested live before a connection is stored."}

def logs(aid, limit=50):
    return db.rows("SELECT action, provider, detail, ts FROM provider_audit WHERE account_id=? ORDER BY ts DESC LIMIT ?",
                   [aid, min(int(limit), 200)])

# ── unified operations ──────────────────────────────────────────
def _s3_client(provider, c):
    import boto3
    kw = {"aws_access_key_id": c["access_key_id"], "aws_secret_access_key": c["secret_access_key"],
          "region_name": c.get("region") or ("auto" if provider == "r2" else "us-east-1")}
    if provider == "r2": kw["endpoint_url"] = f"https://{c['account_id']}.r2.cloudflarestorage.com"
    elif provider == "wasabi": kw["endpoint_url"] = f"https://s3.{c.get('region') or 'eu-central-1'}.wasabisys.com"
    return boto3.client("s3", **kw)

def _op_storage_list(prov, c, p):
    b = p.get("bucket") or ((json.loads(p.get("_meta") or "{}") or {}).get("buckets") or [None])[0]
    if not b: raise ProviderError("Pass a bucket name", "missing_field")
    r = _s3_client(prov, c).list_objects_v2(Bucket=b, Prefix=p.get("prefix", ""), MaxKeys=min(int(p.get("limit", 100)), 1000))
    return {"bucket": b, "objects": [{"key": o["Key"], "size": o["Size"], "modified": str(o.get("LastModified"))} for o in r.get("Contents", [])]}

def _op_storage_get(prov, c, p):
    b = p.get("bucket") or ((json.loads(p.get("_meta") or "{}") or {}).get("buckets") or [None])[0]
    if not b or not p.get("key"): raise ProviderError("Pass bucket and key", "missing_field")
    o = _s3_client(prov, c).get_object(Bucket=b, Key=p["key"])
    body = o["Body"].read()
    try: return {"key": p["key"], "content": body.decode(), "content_type": o.get("ContentType")}
    except UnicodeDecodeError:
        return {"key": p["key"], "content_b64": base64.b64encode(body).decode(), "content_type": o.get("ContentType")}

def _op_storage_put(prov, c, p):
    b = p.get("bucket") or ((json.loads(p.get("_meta") or "{}") or {}).get("buckets") or [None])[0]
    if not b or not p.get("key"): raise ProviderError("Pass bucket and key", "missing_field")
    data = base64.b64decode(p["content_b64"]) if p.get("content_b64") else (p.get("content") or "").encode()
    _s3_client(prov, c).put_object(Bucket=b, Key=p["key"], Body=data,
                                   ContentType=p.get("content_type") or "application/octet-stream")
    return {"key": p["key"], "bytes": len(data), "bucket": b}

def _op_storage_delete(prov, c, p):
    b = p.get("bucket") or ((json.loads(p.get("_meta") or "{}") or {}).get("buckets") or [None])[0]
    if not b or not p.get("key"): raise ProviderError("Pass bucket and key", "missing_field")
    _s3_client(prov, c).delete_object(Bucket=b, Key=p["key"])
    return {"key": p["key"], "deleted": True}

def _upstash(prov, c, p, cmd):
    base = c["rest_url"].rstrip("/")
    st, data = _req("POST", base, {"Authorization": f"Bearer {c['rest_token']}"}, cmd, user_url=True)
    if not (200 <= st < 300): raise ProviderError(_why(st, data), "provider_error", 502)
    return data.get("result", data)

def _op_cache_get(prov, c, p): return {"key": p.get("key"), "value": _upstash(prov, c, p, ["GET", p.get("key")])}
def _op_cache_set(prov, c, p):
    cmd = ["SET", p.get("key"), p.get("value")]
    if p.get("ttl"): cmd += ["EX", int(p["ttl"])]
    return {"key": p.get("key"), "result": _upstash(prov, c, p, cmd)}
def _op_cache_delete(prov, c, p): return {"key": p.get("key"), "result": _upstash(prov, c, p, ["DEL", p.get("key")])}

AI_BASE = {"groq": "https://api.groq.com/openai/v1", "openrouter": "https://openrouter.ai/api/v1",
           "together": "https://api.together.xyz/v1"}

def _op_ai_chat(prov, c, p):
    base = AI_BASE[prov]
    key = c.get("api_key")
    model = p.get("model") or ("llama-3.3-70b-versatile" if prov == "groq" else None)
    if not model: raise ProviderError("Pass a model name", "missing_field")
    st, data = _req("POST", f"{base}/chat/completions", {"Authorization": f"Bearer {key}"},
                    {"model": model, "messages": p.get("messages") or [{"role": "user", "content": p.get("prompt", "")}]})
    if not (200 <= st < 300): raise ProviderError(_why(st, data), "provider_error", 502)
    ch = (data.get("choices") or [{}])[0]
    return {"model": data.get("model", model), "content": (ch.get("message") or {}).get("content", ""),
            "usage": data.get("usage", {})}

def _op_compute_list(prov, c, p):
    if prov == "digitalocean":
        st, d = _req("GET", "https://api.digitalocean.com/v2/droplets", {"Authorization": f"Bearer {c['token']}"})
        if not (200 <= st < 300): raise ProviderError(_why(st, d), "provider_error", 502)
        return {"instances": [{"id": x["id"], "name": x["name"], "status": x["status"], "region": (x.get("region") or {}).get("slug")} for x in d.get("droplets", [])]}
    if prov == "hetzner":
        st, d = _req("GET", "https://api.hetzner.cloud/v1/servers", {"Authorization": f"Bearer {c['token']}"})
        if not (200 <= st < 300): raise ProviderError(_why(st, d), "provider_error", 502)
        return {"instances": [{"id": x["id"], "name": x["name"], "status": x["status"], "region": (x.get("datacenter") or {}).get("location", {}).get("name")} for x in d.get("servers", [])]}
    if prov == "vultr":
        st, d = _req("GET", "https://api.vultr.com/v2/instances", {"Authorization": f"Bearer {c['api_key']}"})
        if not (200 <= st < 300): raise ProviderError(_why(st, d), "provider_error", 502)
        return {"instances": [{"id": x["id"], "name": x.get("label"), "status": x.get("status"), "region": x.get("region")} for x in d.get("instances", [])]}
    st, d = _req("GET", "https://rest.runpod.io/v1/pods", {"Authorization": f"Bearer {c['api_key']}"})
    if not (200 <= st < 300): raise ProviderError(_why(st, d), "provider_error", 502)
    rows = d if isinstance(d, list) else d.get("data", [])
    return {"instances": [{"id": x.get("id"), "name": x.get("name"), "status": x.get("desiredStatus"), "region": x.get("locations")} for x in rows]}

def _op_database_query(prov, c, p):
    url = (p.get("db_url") or c.get("db_url") or "").rstrip("/")
    if not url: raise ProviderError("Pass db_url, the libSQL URL of the database", "missing_field")
    _safe_url(url)
    st, d = _req("POST", f"{url}/v2/pipeline", {"Authorization": f"Bearer {c['api_key']}"},
                 {"requests": [{"type": "execute", "stmt": {"sql": p.get("sql"), "args": []}}, {"type": "close"}]}, user_url=True)
    if not (200 <= st < 300): raise ProviderError(_why(st, d), "provider_error", 502)
    res = ((d.get("results") or [{}])[0].get("response") or {}).get("result") or {}
    cols = [x["name"] for x in res.get("cols", [])]
    rows = [dict(zip(cols, [c2.get("value") for c2 in r])) for r in res.get("rows", [])]
    return {"columns": cols, "rows": rows}

OPS = {
    "storage.list": _op_storage_list, "storage.get": _op_storage_get,
    "storage.put": _op_storage_put, "storage.delete": _op_storage_delete,
    "cache.get": _op_cache_get, "cache.set": _op_cache_set, "cache.delete": _op_cache_delete,
    "ai.chat": _op_ai_chat, "compute.list": _op_compute_list, "database.query": _op_database_query,
}

_RL: dict[str, list] = {}
def _rate(aid, bucket, limit, window=60):
    now = time.time()
    k = f"{aid}:{bucket}"
    hits = [t for t in _RL.get(k, []) if now - t < window]
    if len(hits) >= limit:
        raise ProviderError(f"Rate limit: {limit} {bucket} operations a minute. Slow down.", "rate_limited", 429)
    hits.append(now); _RL[k] = hits

def run_op(aid, service, action, params, conn_id=None):
    op = f"{service}.{action}"
    fn = OPS.get(op)
    if not fn: raise ProviderError(f"'{op}' is not a Stew operation. Available: {', '.join(sorted(OPS))}", "unknown_operation", 404)
    conns = [c for c in _active(aid) if c["id"] == conn_id] if conn_id else \
            [c for c in _active(aid) if BY_ID.get(c["provider"], {}).get("category") == service]
    if not conns:
        raise ProviderError(f"No connected {service} provider. Connect one under Providers.", "no_connection", 409)
    for c in conns:
        if op in BY_ID.get(c["provider"], {}).get("caps", []):
            creds = json.loads(_dec(c["creds_enc"]))
            creds["_meta"] = c["meta"] or "{}"
            params = {**params, "_meta": c["meta"] or "{}"}
            out = fn(c["provider"], creds, params)
            _audit(aid, c["id"], c["provider"], op, "ok")
            return {"provider": c["provider"], "connection": c["id"], "operation": op, **out}
    raise Unsupported(f"None of your connected {service} providers supports {op}. "
                      f"Connected: {', '.join(c['provider'] for c in conns)}")

# ── API ─────────────────────────────────────────────────────────
class ConnectIn(BaseModel):
    provider: str
    label: str = ""
    credentials: dict = Field(default_factory=dict)

class RotateIn(BaseModel):
    credentials: dict = Field(default_factory=dict)

class OpIn(BaseModel):
    params: dict = Field(default_factory=dict)
    connection: str | None = None

def _dep(request: Request):
    """Provider management needs a key scoped for infrastructure, never a public key."""
    row = auth.current(request)
    scopes = (row["scopes"] or "*").split(",")
    if "*" not in scopes and not ({"network", "storage", "database"} & set(scopes)):
        raise HTTPException(403, "This key is not scoped for provider management")
    return row

def _fail(e: ProviderError):
    raise HTTPException(e.status, f"{e}" if e.code in ("unsupported_operation", "connection_limit", "rate_limited", "no_connection")
                        else f"{e}")

@router.get("/v1/spie/catalog")
def spie_catalog(a=Depends(_dep)):
    return catalog(a["aid"], a["plan"])

@router.get("/v1/spie/connections")
def spie_connections(a=Depends(_dep)):
    return {"connections": connections(a["aid"]), "limit": _limit(a["plan"]), "used": len(_active(a["aid"]))}

@router.post("/v1/spie/connections")
def spie_connect(b: ConnectIn, a=Depends(_dep)):
    _rate(a["aid"], "connect", 10)
    try:
        out = connect(a["aid"], a["plan"], b.provider, b.label, b.credentials)
    except ProviderError as e:
        _fail(e)
    auth.meter(a["aid"], "network")
    return out

@router.post("/v1/spie/connections/{cid}/test")
def spie_test(cid: str, a=Depends(_dep)):
    _rate(a["aid"], "test", 30)
    try:
        return test(a["aid"], cid)
    except ProviderError as e:
        _fail(e)

@router.post("/v1/spie/connections/{cid}/rotate")
def spie_rotate(cid: str, b: RotateIn, a=Depends(_dep)):
    _rate(a["aid"], "rotate", 10)
    try:
        return rotate(a["aid"], cid, b.credentials)
    except ProviderError as e:
        _fail(e)

@router.delete("/v1/spie/connections/{cid}")
def spie_disconnect(cid: str, a=Depends(_dep)):
    try:
        return disconnect(a["aid"], cid)
    except ProviderError as e:
        _fail(e)

@router.get("/v1/spie/logs")
def spie_logs(limit: int = 50, a=Depends(_dep)):
    return {"logs": logs(a["aid"], limit)}

@router.get("/v1/spie/services")
def spie_services(a=Depends(_dep)):
    """What the unified API can do right now, given what is actually connected."""
    out = {}
    for c in _active(a["aid"]):
        cat = BY_ID.get(c["provider"], {}).get("category")
        if not cat: continue
        out.setdefault(cat, {"providers": [], "operations": []})
        out[cat]["providers"].append(c["provider"])
        for cap in BY_ID[c["provider"]]["caps"]:
            if cap in OPS and cap not in out[cat]["operations"]: out[cat]["operations"].append(cap)
    return {"services": out, "all_operations": sorted(OPS),
            "note": "Only operations your connected providers really implement are listed."}

@router.post("/v1/x/{service}/{action}")
def spie_op(service: str, action: str, b: OpIn, a=Depends(_dep)):
    _rate(a["aid"], "ops", 120)
    try:
        out = run_op(a["aid"], service, action, b.params, b.connection)
    except ProviderError as e:
        _fail(e)
    auth.meter(a["aid"], "network")
    return out


def _active_count(aid: str) -> int:
    return db.one("SELECT COUNT(*) n FROM provider_connections WHERE account_id=? AND revoked=0", [aid])["n"]

PROVIDERS = {p["id"]: p for p in CATALOG}
