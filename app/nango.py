"""Nango: the OAuth and account-connection layer for SPIE.

Nango holds provider tokens. Stew Cloud never receives a user's provider password,
and no token ever reaches the browser: this module is the only place that reads
credentials, and it runs server side. Connections made through Nango land in the
same provider_connections table as API-key connections, so the unified API and the
plan caps behave identically for both.
"""
import os, time
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from . import auth, db, plans, spie

BASE = os.environ.get("STEW_NANGO_URL", "https://api.nango.dev").rstrip("/")
KEY = (os.environ.get("STEW_NANGO_SECRET_KEY") or "").strip()
router = APIRouter()


def configured() -> bool:
    return bool(KEY)


def _req(method: str, path: str, json=None, params=None, timeout: int = 25):
    if not configured():
        raise HTTPException(503, "Nango is not configured on this engine")
    try:
        with httpx.Client(timeout=timeout) as c:
            r = c.request(method, BASE + path, headers={"Authorization": f"Bearer {KEY}"},
                          json=json, params=params)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"Could not reach Nango ({type(e).__name__})")
    if r.status_code >= 400:
        raise HTTPException(502, f"Nango answered {r.status_code}: {r.text[:180]}")
    return r.json() if r.content else {}


def integrations() -> list:
    return _req("GET", "/integrations").get("data") or []


def connections(limit: int = 200) -> list:
    return _req("GET", "/connection", params={"limit": limit}).get("connections") or []


def connect_session(account_id: str, email: str = "", providers: list | None = None) -> dict:
    """A short-lived session the browser uses to run the provider's own consent screen."""
    body = {"end_user": {"id": account_id, "display_name": email or account_id, "email": email or ""},
            "organization": {"id": "stew-cloud"}}
    if providers:
        body["allowed_integrations"] = providers
    d = _req("POST", "/connect/sessions", json=body)
    return d.get("data", d)


def credentials(provider_config_key: str, connection_id: str) -> dict:
    """Server-side only. Returns the provider credentials Nango holds for this connection."""
    return _req("GET", f"/connection/{connection_id}", params={"provider_config_key": provider_config_key})


def revoke(provider_config_key: str, connection_id: str) -> dict:
    return _req("DELETE", f"/connection/{connection_id}", params={"provider_config_key": provider_config_key})


def proxy(provider_config_key: str, connection_id: str, method: str, endpoint: str, **kw) -> dict:
    """Call the provider's API through Nango, so the token never leaves Nango."""
    headers = {"Provider-Config-Key": provider_config_key, "Connection-Id": connection_id}
    if not configured():
        raise HTTPException(503, "Nango is not configured on this engine")
    with httpx.Client(timeout=30) as c:
        r = c.request(method, f"{BASE}/proxy/{endpoint.lstrip('/')}", headers=headers, **kw)
    try:
        return {"status": r.status_code, "body": r.json()}
    except Exception:  # noqa: BLE001
        return {"status": r.status_code, "body": r.text[:2000]}


# ── API ──────────────────────────────────────────────────────────
def _dep(request: Request):
    row = auth.current(request)
    scopes = (row["scopes"] or "*").split(",")
    if "*" not in scopes and not ({"network", "storage", "database"} & set(scopes)):
        raise HTTPException(403, "This key is not scoped for provider management")
    return row


class SessionIn(BaseModel):
    providers: list | None = None


@router.get("/v1/spie/nango/status")
def nango_status(a=Depends(_dep)):
    if not configured():
        return {"configured": False, "note": "Set STEW_NANGO_SECRET_KEY on the engine to enable OAuth connections."}
    t = time.time()
    try:
        ints = integrations()
        conns = connections(limit=1)
        return {"configured": True, "integrations": len(ints),
                "names": [i.get("unique_key") for i in ints][:40],
                "connections": len(conns), "latency_ms": int((time.time() - t) * 1000)}
    except HTTPException as e:
        return {"configured": True, "error": e.detail}


@router.post("/v1/spie/nango/session")
def nango_session(b: SessionIn, a=Depends(_dep)):
    s = connect_session(a["aid"], a.get("email") or "", b.providers)
    return {"session": s.get("token") or s.get("session_token"), "url": s.get("connect_link") or s.get("url")}


@router.get("/v1/spie/nango/connections")
def nango_list(a=Depends(_dep)):
    rows = [c for c in connections() if str(c.get("end_user", {}).get("id") or c.get("end_user_id") or "") == a["aid"]]
    return {"connections": [{k: c.get(k) for k in ("id", "connection_id", "provider_config_key", "created")} for c in rows]}


class SyncIn(BaseModel):
    provider_config_key: str
    connection_id: str
    provider: str
    label: str = ""


@router.post("/v1/spie/nango/connect")
def nango_connect(b: SyncIn, a=Depends(_dep)):
    """Record a finished Nango authorization as a Stew connection, after proving it works."""
    limit = plans.limits(a["plan"]).get("provider_connections")
    if limit is not None and spie._active_count(a["aid"]) >= limit:
        raise HTTPException(402, f"The {a['plan']} plan allows {limit} connected providers. "
                                 f"Disconnect one, or upgrade for more.")
    if b.provider not in spie.PROVIDERS:
        raise HTTPException(404, "Unknown provider")
    creds = credentials(b.provider_config_key, b.connection_id)
    ok = bool(creds.get("credentials") or creds.get("connection_config"))
    cid = "pc_" + os.urandom(6).hex()
    db.run("INSERT INTO provider_connections(id,account_id,provider,label,creds_enc,status,detail,last_check,created_at,revoked,auth_mode) "
           "VALUES(?,?,?,?,?,?,?,?,?,0,'nango')",
           [cid, a["aid"], b.provider, b.label or b.provider_config_key, "",
            "operational" if ok else "error",
            "Authorized through Nango" if ok else "Nango has no credentials for that connection",
            int(time.time())])
    spie._audit(a["aid"], cid, b.provider, "connected", "via Nango")
    return {"id": cid, "status": "operational" if ok else "error", "auth_mode": "nango"}


@router.delete("/v1/spie/nango/connections/{connection_id}")
def nango_revoke(connection_id: str, provider_config_key: str, a=Depends(_dep)):
    revoke(provider_config_key, connection_id)
    db.run("UPDATE provider_connections SET status='revoked', revoked=1, creds_enc='' "
           "WHERE account_id=? AND provider=? AND revoked=0", [a["aid"], provider_config_key])
    return {"revoked": connection_id}
