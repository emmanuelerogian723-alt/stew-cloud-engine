"""One Stew key unlocks every service. Keys are stored hashed, shown once."""
import hashlib, secrets, time, datetime
from fastapi import Header, HTTPException, Request
from . import db, config, plans

def _hash(k: str) -> str:
    return hashlib.sha256(k.encode()).hexdigest()

def new_key() -> tuple[str, str, str]:
    raw = "stew_live_" + secrets.token_hex(24)
    return raw, raw[:14], _hash(raw)

def today() -> str:
    return datetime.datetime.utcnow().strftime("%Y-%m-%d")

def create_account(email: str, name: str = "") -> dict:
    email = email.strip().lower()
    existing = db.one("SELECT * FROM accounts WHERE email=?", [email])
    if existing:
        raise HTTPException(409, "An account with this email already exists")
    aid = "acc_" + secrets.token_hex(8)
    db.run("INSERT INTO accounts(id,email,name,plan,created_at) VALUES(?,?,?,?,?)",
           [aid, email, name or email.split("@")[0], "free", int(time.time())])
    raw, prefix, h = new_key()
    db.run("INSERT INTO api_keys(id,account_id,key_hash,prefix,label,created_at) VALUES(?,?,?,?,?,?)",
           ["key_" + secrets.token_hex(6), aid, h, prefix, "default", int(time.time())])
    return {"account_id": aid, "email": email, "plan": "free", "api_key": raw,
            "note": "Copy this key now. It is shown only once."}

def mint_key(account_id: str, label: str = "key", scopes: str = "*") -> dict:
    raw, prefix, h = new_key()
    kid = "key_" + secrets.token_hex(6)
    db.run("INSERT INTO api_keys(id,account_id,key_hash,prefix,label,scopes,created_at) VALUES(?,?,?,?,?,?,?)",
           [kid, account_id, h, prefix, label[:60], scopes, int(time.time())])
    return {"id": kid, "api_key": raw, "label": label, "scopes": scopes,
            "note": "Copy this key now. It is shown only once."}

def _extract(request: Request) -> str:
    h = request.headers.get("authorization", "")
    if h.lower().startswith("bearer "):
        return h[7:].strip()
    return request.headers.get("x-api-key", "").strip()

def current(request: Request) -> dict:
    raw = _extract(request)
    if not raw.startswith("stew_"):
        raise HTTPException(401, "Missing Stew key. Send Authorization: Bearer stew_live_...")
    row = db.one("""SELECT k.id kid, k.scopes, k.revoked, a.id aid, a.email, a.plan
                    FROM api_keys k JOIN accounts a ON a.id=k.account_id WHERE k.key_hash=?""",
                 [_hash(raw)])
    if not row or row["revoked"]:
        raise HTTPException(401, "Invalid or revoked key")
    db.run("UPDATE api_keys SET last_used=? WHERE id=?", [int(time.time()), row["kid"]])
    request.state.acct = row
    return row

def require(service: str):
    """Dependency: authenticate, check scope, enforce the daily call allowance."""
    def dep(request: Request) -> dict:
        row = current(request)
        scopes = (row["scopes"] or "*").split(",")
        if "*" not in scopes and service not in scopes:
            raise HTTPException(403, f"This key is not scoped for '{service}'")
        limit = plans.limits(row["plan"])["calls_day"]
        used = db.one("SELECT COUNT(*) n FROM usage WHERE account_id=? AND day=?",
                      [row["aid"], today()])["n"]
        if used >= limit:
            raise HTTPException(429, f"Daily limit of {limit} calls reached on the {row['plan']} plan",
                                headers={"Retry-After": "3600"})
        return row
    return dep

def meter(account_id: str, service: str, units: float = 1.0):
    db.run("INSERT INTO usage(account_id,service,units,ts,day) VALUES(?,?,?,?,?)",
           [account_id, service, units, int(time.time()), today()])
