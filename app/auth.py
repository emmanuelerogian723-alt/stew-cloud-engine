"""One Stew key unlocks every service. Keys are stored hashed, shown once.
Accounts also get a real password login so people can come back to their console."""
import hashlib, secrets, time, datetime, hmac
from fastapi import Header, HTTPException, Request
from . import db, config, plans

def _hash(k: str) -> str:
    return hashlib.sha256(k.encode()).hexdigest()

def new_key() -> tuple[str, str, str]:
    raw = "stew_live_" + secrets.token_hex(24)
    return raw, raw[:14], _hash(raw)

def today() -> str:
    return datetime.datetime.utcnow().strftime("%Y-%m-%d")

# ───────────────────────── passwords
def pw_hash(password: str) -> str:
    salt = secrets.token_hex(16)
    it = 240_000
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), it)
    return f"pbkdf2_sha256${it}${salt}${dk.hex()}"

def pw_verify(password: str, stored: str | None) -> bool:
    if not stored or stored.count("$") != 3:
        return False
    algo, it, salt, digest = stored.split("$")
    if algo != "pbkdf2_sha256":
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), int(it))
    return hmac.compare_digest(dk.hex(), digest)

# ───────────────────────── accounts
def create_account(email: str, name: str = "", password: str | None = None, marketing: int = 1) -> dict:
    email = email.strip().lower()
    existing = db.one("SELECT * FROM accounts WHERE email=?", [email])
    if existing:
        raise HTTPException(409, "An account with this email already exists. Sign in instead.")
    aid = "acc_" + secrets.token_hex(8)
    db.run("INSERT INTO accounts(id,email,name,plan,created_at,password_hash,marketing,verified) VALUES(?,?,?,?,?,?,?,?)",
           [aid, email, name or email.split("@")[0], "free", int(time.time()),
            pw_hash(password) if password else None, int(marketing), 0])
    raw, prefix, h = new_key()
    db.run("INSERT INTO api_keys(id,account_id,key_hash,prefix,label,created_at) VALUES(?,?,?,?,?,?)",
           ["key_" + secrets.token_hex(6), aid, h, prefix, "default", int(time.time())])
    return {"account_id": aid, "email": email, "plan": "free", "api_key": raw,
            "note": "Copy this key now. It is shown only once."}

def account(aid: str) -> dict | None:
    return db.one("SELECT id,email,name,plan,created_at,marketing,last_login,avatar FROM accounts WHERE id=?", [aid])

def login(email: str, password: str) -> dict:
    email = (email or "").strip().lower()
    row = db.one("SELECT * FROM accounts WHERE email=?", [email])
    if not row or not pw_verify(password or "", row.get("password_hash")):
        raise HTTPException(401, "Wrong email or password")
    db.run("UPDATE accounts SET last_login=? WHERE id=?", [int(time.time()), row["id"]])
    return row

def set_password(aid: str, password: str):
    if len(password or "") < 8:
        raise HTTPException(400, "Use at least 8 characters")
    db.run("UPDATE accounts SET password_hash=? WHERE id=?", [pw_hash(password), aid])

# ───────────────────────── sessions
SESSION_DAYS = 30

def new_session(aid: str, ua: str = "") -> str:
    raw = "stew_sess_" + secrets.token_hex(32)
    db.run("INSERT INTO sessions(id,account_id,token_hash,created_at,expires,ua) VALUES(?,?,?,?,?,?)",
           ["ses_" + secrets.token_hex(6), aid, _hash(raw), int(time.time()),
            int(time.time()) + SESSION_DAYS * 86400, (ua or "")[:120]])
    return raw

def session_account(raw: str) -> dict | None:
    if not raw or not raw.startswith("stew_sess_"):
        return None
    row = db.one("""SELECT s.id sid, s.expires, a.id aid, a.email, a.plan, a.name, a.created_at, a.marketing
                    FROM sessions s JOIN accounts a ON a.id=s.account_id WHERE s.token_hash=?""", [_hash(raw)])
    if not row:
        return None
    if int(row["expires"] or 0) < time.time():
        db.run("DELETE FROM sessions WHERE id=?", [row["sid"]])
        return None
    return row

def drop_session(raw: str):
    if raw:
        db.run("DELETE FROM sessions WHERE token_hash=?", [_hash(raw)])

def bearer(request: Request) -> str:
    h = request.headers.get("authorization", "")
    if h.lower().startswith("bearer "):
        return h[7:].strip()
    return request.headers.get("x-api-key", "").strip()

# ───────────────────────── api keys
def mint_key(account_id: str, label: str = "key", scopes: str = "*", expires_in_days: int = 0) -> dict:
    raw, prefix, h = new_key()
    kid = "key_" + secrets.token_hex(6)
    now = int(time.time())
    exp = now + expires_in_days * 86400 if expires_in_days else 0
    try:
        db.run("ALTER TABLE api_keys ADD COLUMN expires_at INTEGER DEFAULT 0")
    except Exception:
        pass
    db.run("INSERT INTO api_keys(id,account_id,key_hash,prefix,label,scopes,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)",
           [kid, account_id, h, prefix, label[:60], scopes, now, exp])
    return {"id": kid, "api_key": raw, "label": label, "scopes": scopes, "expires_at": exp,
            "note": "Copy this key now. It is shown only once."}

def current(request: Request) -> dict:
    raw = bearer(request)
    if raw.startswith("stew_sess_"):
        # the console signs in with a session token and gets the same access as its own key
        s = session_account(raw)
        if not s:
            raise HTTPException(401, "Session expired, sign in again")
        request.state.acct = s
        return {"aid": s["aid"], "email": s["email"], "plan": s["plan"],
                "kid": None, "scopes": "*", "revoked": 0}
    if not raw.startswith("stew_"):
        raise HTTPException(401, "Missing Stew key. Send Authorization: Bearer stew_live_...")
    row = db.one("""SELECT k.id kid, k.scopes, k.revoked, k.expires_at, a.id aid, a.email, a.plan
                    FROM api_keys k JOIN accounts a ON a.id=k.account_id WHERE k.key_hash=?""",
                 [_hash(raw)])
    if not row or row["revoked"]:
        raise HTTPException(401, "Invalid or revoked key")
    if row.get("expires_at") and int(row["expires_at"]) < int(time.time()):
        raise HTTPException(401, "This key has expired. Create a new one in the console.")
    db.run("UPDATE api_keys SET last_used=? WHERE id=?", [int(time.time()), row["kid"]])
    request.state.acct = row
    return row

def any_key(request: Request) -> dict:
    """Any valid key or session, whatever its scopes: needed for /v1/me and /v1/usage."""
    return current(request)


def require(service: str):
    """Dependency: authenticate, check scope, enforce the daily call allowance."""
    def dep(request: Request) -> dict:
        row = current(request)
        scopes = (row["scopes"] or "*").split(",")
        if "*" not in scopes and service not in scopes:
            raise HTTPException(403, f"This key is not scoped for '{service}'")
        # a disabled product refuses calls, so the console toggles mean something
        if service in getattr(plans, "PRODUCT_IDS", ()):
            enabled = db.one("SELECT 1 x FROM products WHERE account_id=? AND product=?", [row["aid"], service])
            if not enabled:
                raise HTTPException(403, f"Stew {service.title()} is turned off for this account. Turn it on in the console, then retry.")
        limit = plans.limits(row["plan"])["calls_day"]
        used = db.one("SELECT COUNT(*) n FROM usage WHERE account_id=? AND day=?",
                      [row["aid"], today()])["n"]
        if used >= limit:
            raise HTTPException(429, f"Daily limit of {limit} calls reached on the {row['plan']} plan",
                                headers={"Retry-After": "3600"})
        return row
    return dep

BILLABLE = {"storage", "database", "memory", "vector", "network", "jobs", "compute", "ai_tokens"}

def meter(account_id: str, service: str, units: float = 1.0, plan: str | None = None):
    db.run("INSERT INTO usage(account_id,service,units,ts,day) VALUES(?,?,?,?,?)",
           [account_id, service, units, int(time.time()), today()])
    if service in BILLABLE:
        try:
            from . import money
            money.record(account_id, service, units, plan=plan or "free")
        except Exception:
            pass   # billing must never break the request that produced the usage

# ───────────────────────── session-or-key guard for the console
def console_account(request: Request) -> dict:
    raw = bearer(request)
    s = session_account(raw)
    if s:
        request.state.acct = s
        return s
    acct = current(request)
    scopes = [x.strip() for x in (acct.get("scopes") or "").split(",") if x.strip()]
    if "*" not in scopes:
        raise HTTPException(403, "This key is scoped to " + (", ".join(scopes) or "nothing") +
                            ". The console needs a signed-in session or a full-access key, and scoped keys cannot mint keys.")
    return acct

def optional_key(request: Request) -> dict:
    """Authenticate if a key is present, otherwise continue anonymously (used by share links)."""
    raw = bearer(request)
    if not raw:
        return {"aid": None}
    return current(request)
