"""Stew Guard: the security layer.

Scans source for secrets and unsafe patterns, checks packages against OSV,
scores URLs for phishing, ingests runtime attack events and issues CAPTCHA
challenges that a server can verify without a session.
"""
import base64, hashlib, hmac, json, re, secrets, time
import httpx
from . import config, db, reputation

def init():
    for sql in (
        "CREATE TABLE IF NOT EXISTS guard_scans(id TEXT PRIMARY KEY, account_id TEXT, kind TEXT, target TEXT, score INTEGER, findings TEXT, created_at INTEGER)",
        "CREATE TABLE IF NOT EXISTS guard_events(id TEXT PRIMARY KEY, account_id TEXT, kind TEXT, severity TEXT, ip TEXT, path TEXT, detail TEXT, ts INTEGER)",
        "CREATE TABLE IF NOT EXISTS guard_settings(account_id TEXT PRIMARY KEY, site_key TEXT, mode TEXT, created_at INTEGER)",
        "CREATE INDEX IF NOT EXISTS guard_ev ON guard_events(account_id, ts)",
        "CREATE TABLE IF NOT EXISTS guard_challenges(id TEXT PRIMARY KEY, site_key TEXT, answer TEXT, exp INTEGER, used INTEGER DEFAULT 0, origin TEXT, pow_seed TEXT, ip TEXT, created_at INTEGER)",
        "CREATE TABLE IF NOT EXISTS guard_passes(id TEXT PRIMARY KEY, site_key TEXT, exp INTEGER, used INTEGER DEFAULT 0, origin TEXT, ip TEXT, created_at INTEGER)",
        "CREATE TABLE IF NOT EXISTS guard_rl(k TEXT PRIMARY KEY, win INTEGER, n INTEGER)",
        "CREATE INDEX IF NOT EXISTS guard_ch_exp ON guard_challenges(exp)",
        "CREATE INDEX IF NOT EXISTS guard_ps_exp ON guard_passes(exp)",
    ):
        try: db.run(sql)
        except Exception: pass
    # origin allowlist arrived later, so add the column if this database predates it
    try: db.run("ALTER TABLE guard_settings ADD COLUMN origins TEXT DEFAULT '[]'")
    except Exception: pass
init()

SECRETS = [
    ("aws_access_key", r"AKIA[0-9A-Z]{16}", "critical"),
    ("aws_secret", r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}", "critical"),
    ("openai_key", r"sk-[A-Za-z0-9]{32,}", "critical"),
    ("stripe_live", r"sk_live_[A-Za-z0-9]{16,}", "critical"),
    ("google_api", r"AIza[0-9A-Za-z\-_]{35}", "high"),
    ("private_key", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "critical"),
    ("jwt", r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "medium"),
    ("generic_secret", r"(?i)(password|passwd|secret|token)\s*[:=]\s*['\"][^'\"]{6,}['\"]", "high"),
]
PATTERNS = [
    ("eval_use", r"\beval\s*\(", "high", "eval executes attacker-controlled strings"),
    ("exec_use", r"\bexec\s*\(", "high", "exec runs arbitrary code"),
    ("shell_true", r"shell\s*=\s*True", "high", "shell=True allows command injection"),
    ("os_system", r"os\.system\s*\(", "medium", "prefer subprocess with a list of args"),
    ("sql_concat", r"(?i)(select|insert|update|delete)[^;]{0,80}(\+|%s|\.format\(|f['\"])", "high", "string-built SQL invites injection"),
    ("inner_html", r"innerHTML\s*=", "medium", "use textContent or sanitise first"),
    ("weak_hash", r"(?i)\b(md5|sha1)\s*\(", "medium", "md5 and sha1 are broken for passwords"),
    ("insecure_random", r"Math\.random\(\)", "low", "not cryptographic randomness"),
    ("http_url", r"http://[a-z0-9.\-]+", "low", "plaintext transport"),
    ("debug_on", r"(?i)debug\s*=\s*True", "medium", "debug mode leaks stack traces"),
    ("pickle_load", r"pickle\.loads?\s*\(", "high", "pickle deserialisation is remote code execution"),
    ("verify_false", r"verify\s*=\s*False", "high", "TLS verification disabled"),
]
SUSPICIOUS_TLD = (".zip", ".mov", ".top", ".xyz", ".click", ".gq", ".tk", ".cf", ".work", ".support")

def _sig(data: str) -> str:
    return hmac.new((config.ADMIN_SECRET or "stew-dev").encode(), data.encode(), hashlib.sha256).hexdigest()[:32]

def scan_code(account_id, code, name="snippet"):
    findings = []
    for rule, pat, sev, why in PATTERNS:
        for m in re.finditer(pat, code):
            line = code[:m.start()].count("\n") + 1
            findings.append({"rule": rule, "severity": sev, "line": line, "why": why,
                             "match": code[m.start():m.start() + 60].replace("\n", " ")})
    for rule, pat, sev in SECRETS:
        for m in re.finditer(pat, code):
            line = code[:m.start()].count("\n") + 1
            findings.append({"rule": "secret:" + rule, "severity": sev, "line": line,
                             "why": "live credential committed in source", "match": m.group()[:6] + "…"})
    return _store(account_id, "code", name, findings)

def _score(findings):
    w = {"critical": 25, "high": 12, "medium": 5, "low": 2}
    return max(0, 100 - sum(w.get(f["severity"], 1) for f in findings))

def _store(account_id, kind, target, findings):
    sid = "scan_" + secrets.token_hex(6); now = int(time.time())
    score = _score(findings)
    db.run("INSERT INTO guard_scans(id,account_id,kind,target,score,findings,created_at) VALUES(?,?,?,?,?,?,?)",
           [sid, account_id, kind, target[:200], score, json.dumps(findings), now])
    return {"scan_id": sid, "score": score, "findings": findings, "count": len(findings)}

def scan_package(account_id, name, version="", ecosystem="auto"):
    """Query OSV for every ecosystem the name could belong to, in one round trip."""
    eco = (ecosystem or "auto").lower()
    if eco in ("auto", ""):
        targets = ["npm", "PyPI"] if (name.startswith("@") or "/" in name) else ["PyPI", "npm"]
    elif eco in ("npm", "pypi"):
        targets = ["npm" if eco == "npm" else "PyPI"]
    else:
        raise ValueError("ecosystem must be auto, npm or pypi")
    queries = []
    for e in targets:
        q = {"package": {"name": name, "ecosystem": e}}
        if version:
            q["version"] = version
        queries.append(q)
    vulns, errors = [], []
    try:
        with httpx.Client(timeout=15) as c:
            r = c.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
        if r.status_code == 200:
            for e, res in zip(targets, r.json().get("results", [])):
                for v in (res.get("vulns") or []):
                    v = dict(v); v["_eco"] = e; vulns.append(v)
        else:
            errors.append(f"OSV returned {r.status_code}")
    except Exception as ex:
        errors.append(f"OSV unreachable: {type(ex).__name__}")
    seen, findings = set(), []
    for v in vulns:
        vid = v.get("id", "")
        if vid in seen:
            continue
        seen.add(vid)
        findings.append({"rule": f"osv:{vid}",
                         "severity": "high" if v.get("severity") else "medium",
                         "line": 0,
                         "why": (v.get("summary") or "known vulnerability")[:160],
                         "match": (v.get("aliases") or [vid])[0],
                         "ecosystem": v.get("_eco", "")})
    out = _store(account_id, "package", name + ("@" + version if version else ""), findings)
    out["ecosystems"] = targets
    if errors:
        out["warning"] = "; ".join(errors) + " so an empty result here is not proof of safety"
    return out


def scan_url(account_id, url):
    findings = []
    from urllib.parse import urlparse
    p = urlparse(url if "://" in url else "https://" + url)
    host = (p.hostname or "").lower()
    if p.scheme != "https":
        findings.append({"rule": "no_tls", "severity": "high", "line": 0, "why": "traffic is not encrypted", "match": url[:60]})
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
        findings.append({"rule": "ip_host", "severity": "medium", "line": 0, "why": "links to a bare IP are a phishing signal", "match": host})
    if host.startswith("xn--") or ".xn--" in host:
        findings.append({"rule": "punycode", "severity": "high", "line": 0, "why": "punycode can imitate a known brand", "match": host})
    if host.endswith(SUSPICIOUS_TLD):
        findings.append({"rule": "bad_tld", "severity": "medium", "line": 0, "why": "TLD is heavily abused", "match": host})
    if len(url) > 120:
        findings.append({"rule": "long_url", "severity": "low", "line": 0, "why": "long URLs hide the real destination", "match": url[:60]})
    if "@" in (p.netloc or ""):
        findings.append({"rule": "userinfo_trick", "severity": "high", "line": 0, "why": "credentials in the URL disguise the host", "match": p.netloc[:60]})
    return _store(account_id, "url", url, findings)

def record_event(account_id, kind, severity="medium", ip="", path="", detail=""):
    eid = "evt_" + secrets.token_hex(6)
    db.run("INSERT INTO guard_events(id,account_id,kind,severity,ip,path,detail,ts) VALUES(?,?,?,?,?,?,?,?)",
           [eid, account_id, kind[:40], severity[:12], ip[:64], path[:300], str(detail)[:500], int(time.time())])
    return {"id": eid}

def summary(account_id):
    now = int(time.time()); day = now - 86400
    scans = db.rows("SELECT id,kind,target,score,findings,created_at FROM guard_scans WHERE account_id=? ORDER BY created_at DESC LIMIT 20", [account_id])
    ev = db.rows("SELECT kind,severity,COUNT(*) n FROM guard_events WHERE account_id=? AND ts>=? GROUP BY kind,severity", [account_id, day])
    recent = db.rows("SELECT kind,severity,ip,path,detail,ts FROM guard_events WHERE account_id=? ORDER BY ts DESC LIMIT 30", [account_id])
    total_find = sum(len(json.loads(s["findings"] or "[]")) for s in scans)
    blocked = sum(r["n"] for r in ev)
    score = round(sum(s["score"] for s in scans) / len(scans)) if scans else 100
    return {"score": score, "scans": [dict(s, findings=json.loads(s["findings"] or "[]")) for s in scans],
            "events_24h": ev, "blocked_24h": blocked, "recent": recent,
            "counts": {"findings": total_find, "events": blocked}}

def site_key(account_id):
    row = db.one("SELECT site_key, mode FROM guard_settings WHERE account_id=?", [account_id])
    if not row:
        sk = "stg_" + secrets.token_hex(10)
        db.run("INSERT INTO guard_settings(account_id,site_key,mode,created_at) VALUES(?,?,?,?)", [account_id, sk, "pow", int(time.time())])
        return {"site_key": sk, "mode": "pow"}
    return {"site_key": row["site_key"], "mode": row["mode"]}

# ── CAPTCHA: server-held challenges, single use, proof of work ───────────
DIFFICULTY = 4          # hex zeros a client must find
CHALLENGE_TTL = 120     # seconds a challenge stays valid
PASS_TTL = 300          # seconds a pass_token stays valid
MIN_SOLVE_MS = 1500     # nobody reads a question and answers in under 1.5s
PASS_SCORE = 40         # anything at or above this is refused, not just "bot"


class RateLimited(Exception):
    """Raised when a caller exceeds its issue/verify budget."""


def _secret() -> bytes:
    return (getattr(config, "GUARD_SECRET", "") or config.ADMIN_SECRET or "stew-guard-dev").encode()


def _h(data: str) -> str:
    return hmac.new(_secret(), data.encode(), hashlib.sha256).hexdigest()


def _rl(key: str, limit: int, window: int = 60) -> bool:
    """Fixed-window counter in the database, so restarts do not reset abuse budgets."""
    win = int(time.time()) // window
    k = f"{key}:{win}"
    try:
        db.run("INSERT INTO guard_rl(k,win,n) VALUES(?,?,1) "
               "ON CONFLICT(k) DO UPDATE SET n=n+1", [k, win])
        row = db.one("SELECT n FROM guard_rl WHERE k=?", [k])
        return int((row or {}).get("n") or 1) <= limit
    except Exception:
        return True


def _pow_ok(seed: str, nonce: str, difficulty: int = DIFFICULTY) -> bool:
    if not seed or nonce is None:
        return False
    return hashlib.sha256(f"{seed}:{nonce}".encode()).hexdigest().startswith("0" * difficulty)


def _origin_ok(origin: str, allow: list) -> bool:
    if not allow:
        return True
    o = (origin or "").rstrip("/").lower()
    for a in allow:
        a = (a or "").rstrip("/").lower()
        if not a:
            continue
        if a == o or (a.startswith("*.") and o.endswith(a[1:])):
            return True
    return False


def set_origins(account_id: str, origins: list) -> dict:
    clean = [str(o).strip().rstrip("/").lower() for o in origins if str(o).strip()][:20]
    db.run("UPDATE guard_settings SET origins=? WHERE account_id=?", [json.dumps(clean), account_id])
    return {"origins": clean}


def _settings(site_key: str):
    row = db.one("SELECT account_id, origins FROM guard_settings WHERE site_key=?", [site_key])
    if not row:
        raise ValueError("Unknown site key")
    return row, json.loads(row.get("origins") or "[]")


def _puzzle() -> tuple[str, str, str]:
    """Pick a puzzle. The answer is only ever stored on the server."""
    import random
    kind = random.choice(["sum", "product", "diff", "largest"])
    if kind == "sum":
        a, b = random.randint(2, 19), random.randint(2, 19)
        return kind, f"{a} + {b} = ?", str(a + b)
    if kind == "product":
        a, b = random.randint(2, 9), random.randint(2, 9)
        return kind, f"{a} x {b} = ?", str(a * b)
    if kind == "diff":
        a, b = random.randint(9, 24), random.randint(1, 8)
        return kind, f"{a} - {b} = ?", str(a - b)
    nums = random.sample(range(3, 40), 3)
    big = max(nums)
    return kind, "largest of " + ", ".join(map(str, nums)) + " = ?", str(big)


def captcha_issue(site_key, origin="", ip=""):
    """Mint a challenge. The operands never leave the database."""
    if not _rl("issue:sk:" + site_key, 120):
        raise RateLimited("Too many challenges for this site key. Wait a minute.")
    if not _rl("issue:ip:" + (ip or "noip"), 30 if ip else 60):
        raise RateLimited("Too many challenges from this address. Wait a minute.")
    _, allow = _settings(site_key)
    if not _origin_ok(origin, allow):
        raise PermissionError(f"Origin {origin or '(none)'} is not allowed for this site key")
    kind, prompt, answer = _puzzle()
    cid = "ch_" + secrets.token_hex(16)
    now = int(time.time())
    seed = secrets.token_hex(8)
    db.run("INSERT INTO guard_challenges(id,site_key,answer,exp,used,origin,pow_seed,ip,created_at) "
           "VALUES(?,?,?,?,0,?,?,?,?)",
           [cid, site_key, answer, now + CHALLENGE_TTL, origin or "", seed, ip or "", now])
    return {"challenge_id": cid, "question": prompt, "prompt": prompt, "kind": kind, "expires": now + CHALLENGE_TTL,
            "pow": {"seed": seed, "difficulty": DIFFICULTY}, "site_key": site_key,
            "min_ms": MIN_SOLVE_MS}


def captcha_verify(site_key, challenge_id, answer, pow_nonce="", signals=None, origin="", ip=""):
    """Verify once. The challenge is burnt whether or not the answer is right."""
    if not _rl("verify:ip:" + (ip or "noip"), 40 if ip else 80):
        raise RateLimited("Too many verification attempts from this address.")
    if not _rl("verify:sk:" + site_key, 200):
        raise RateLimited("Too many verification attempts for this site key.")
    row = db.one("SELECT * FROM guard_challenges WHERE id=? AND site_key=?", [challenge_id, site_key])
    if not row:
        raise ValueError("Unknown challenge")
    burnt = db.run("UPDATE guard_challenges SET used=1 WHERE id=? AND used=0", [challenge_id])
    if not burnt.get("affected"):
        raise ValueError("Challenge already used")
    now = int(time.time())
    if now > int(row["exp"]):
        raise ValueError("Challenge expired")
    # reputation runs before behaviour: a blocked or anonymised address is refused outright
    rep = reputation.ip_signals(ip) if ip else {"risk": 0, "blocked": False, "reasons": []}
    if rep.get("blocked"):
        record_event(row["site_key"], "captcha_blocked", "high", ip, origin, "; ".join(rep.get("reasons") or [])[:300])
        return {"ok": False, "verdict": "blocked", "reason": "this address is blocked",
                "signals": {"verdict": "blocked", "score": 100, "reasons": rep.get("reasons") or []}}
    _, allow = _settings(site_key)
    if not _origin_ok(origin or row["origin"], allow):
        raise PermissionError("Origin is not allowed for this site key")
    if not _pow_ok(row["pow_seed"], str(pow_nonce or "")):
        return {"ok": False, "verdict": "bot", "reason": "proof of work missing or wrong",
                "signals": {"verdict": "bot", "score": 100, "reasons": ["no valid proof of work"]}}
    elapsed_ms = (now - int(row["created_at"])) * 1000
    if elapsed_ms < MIN_SOLVE_MS:
        record_event(row["site_key"], "captcha_fast", "medium", ip, origin, f"{elapsed_ms}ms")
        return {"ok": False, "verdict": "bot", "reason": "answered faster than a human can read it",
                "signals": {"verdict": "bot", "score": 100, "reasons": [f"answered in {elapsed_ms}ms"]}}
    if not hmac.compare_digest(str(answer).strip(), str(row["answer"])):
        return {"ok": False, "verdict": "human", "reason": "wrong answer",
                "signals": {"verdict": "human", "score": 0, "reasons": ["arithmetic was wrong"]}}
    verdict = detect(signals or {}, {"ip": ip, "origin": origin, "reputation": rep})
    if verdict["verdict"] != "human" or verdict["score"] >= PASS_SCORE:
        record_event(row["site_key"], "captcha_" + verdict["verdict"], "high", ip, origin,
                     "; ".join(verdict["reasons"])[:300])
        return {"ok": False, "verdict": verdict["verdict"],
                "reason": "the sensors did not see a human at this browser",
                "signals": verdict}
    pid = "ps_" + secrets.token_hex(16)
    exp = now + PASS_TTL
    db.run("INSERT INTO guard_passes(id,site_key,exp,used,origin,ip,created_at) VALUES(?,?,?,0,?,?,?)",
           [pid, site_key, exp, origin or "", ip or "", now])
    return {"ok": True, "verdict": "human", "signals": verdict,
            "pass_token": f"{pid}.{exp}.{_h(site_key + '|' + pid + '|' + str(exp))}",
            "expires": exp}


def captcha_consume(site_key, pass_token, origin="", ip=""):
    """Backend-side check. A pass is accepted once, then it is dead."""
    if not _rl("consume:ip:" + (ip or "noip"), 120 if ip else 240):
        raise RateLimited("Too many consumption attempts from this address.")
    try:
        pid, exp, sig = str(pass_token).split(".")
        exp = int(exp)
    except Exception:
        raise ValueError("Malformed pass token")
    if not hmac.compare_digest(sig, _h(site_key + "|" + pid + "|" + str(exp))):
        raise ValueError("Bad pass signature")
    if int(time.time()) > exp:
        raise ValueError("Pass expired")
    row = db.one("SELECT * FROM guard_passes WHERE id=? AND site_key=?", [pid, site_key])
    if not row:
        raise ValueError("Unknown pass")
    _, allow = _settings(site_key)
    if not _origin_ok(origin, allow):
        raise PermissionError("Origin is not allowed for this site key")
    burnt = db.run("UPDATE guard_passes SET used=1 WHERE id=? AND used=0", [pid])
    if not burnt.get("affected"):
        raise ValueError("Pass already used")
    return {"ok": True, "site_key": site_key, "consumed_at": int(time.time()),
            "origin": origin or row.get("origin") or ""}


# ── sensors: is this a human, a script, or an AI agent? ──────────────────
BOT_UA = ("bot", "crawler", "spider", "headless", "phantom", "selenium", "puppeteer",
          "playwright", "python-requests", "curl/", "wget", "go-http", "java/", "okhttp",
          "scrapy", "httpclient", "axios", "node-fetch", "postman", "undici", "electron")
AI_UA = ("gptbot", "claudebot", "anthropic", "perplexity", "ccbot", "bytespider",
         "google-extended", "applebot-extended", "meta-external", "cohere", "youbot",
         "diffbot", "omgili", "chatgpt-user", "claude-web", "openai")
DC_HOSTS = ("amazonaws", "googleusercontent", "azure", "microsoft", "digitalocean", "linode",
            "ovh", "hetzner", "render.com", "cloudflare", "vultr", "scaleway", "oracle",
            "alibaba", "tencent", "contabo", "hostinger", "choopa", "leaseweb")
_dns_cache: dict[str, tuple] = {}


def _datacenter(ip: str) -> bool:
    """Reverse DNS is a cheap, keyless hint that a request came from a server, not a phone."""
    if not ip or ip.startswith(("10.", "127.", "192.168.", "172.16.", "::1")):
        return False
    hit = _dns_cache.get(ip)
    if hit and time.time() - hit[1] < 3600:
        return hit[0]
    import socket
    try:
        host = socket.gethostbyaddr(ip)[0].lower()
        res = any(k in host for k in DC_HOSTS)
    except Exception:
        res = False
    _dns_cache[ip] = (res, time.time())
    return res


def detect(signals: dict, meta: dict | None = None) -> dict:
    """Score a browser session. Missing evidence fails; it never counts as human."""
    s = signals or {}
    meta = meta or {}
    # transport headers come from the request itself, not from anything the client claims
    srv = s.get("server") or {}
    ua = (srv.get("ua") or s.get("ua") or "").lower()
    h = {str(k).lower(): str(v) for k, v in (srv.get("headers") or s.get("headers") or {}).items()}
    pts = [p for p in (s.get("points") or []) if isinstance(p, (list, tuple)) and len(p) >= 2]
    keys = s.get("keys") or []
    dur = float(s.get("duration_ms") or 0)
    dwell = float(s.get("time_on_page_ms") or 0)
    score, why, kind, fails = 0, [], "browser", []

    def fail(reason):
        fails.append(reason)

    if not ua:
        fail("no user agent at all")
    elif any(k in ua for k in AI_UA):
        score += 95; why.append("user agent identifies an AI agent"); kind = "ai_agent"
    elif any(k in ua for k in BOT_UA):
        score += 80; why.append("user agent is a known automation client"); kind = "script"
    if s.get("webdriver"):
        fail("navigator.webdriver is set, so the browser is under remote control")
    if not h.get("accept-language"):
        fail("no accept-language header")
    if "sec-ch-ua" not in h and not any(b in ua for b in ("firefox", "safari")):
        score += 15; why.append("no client hints on a browser that should send them")
    if not h.get("sec-fetch-mode") and not any(b in ua for b in ("firefox", "safari")):
        score += 10; why.append("no fetch metadata")
    if not pts and not keys:
        fail("no pointer and no keyboard evidence at all")
    if dur and dur < 500:
        score += 30; why.append("session shorter than a human interaction")
    turns = 0
    rich_path = False
    if len(pts) >= 6:
        xs = [float(p[0]) for p in pts]
        ys = [float(p[1]) for p in pts]
        span = max(max(xs) - min(xs), max(ys) - min(ys))
        steps = len(xs)
        jitter = len(set((round(x), round(y)) for x, y in zip(xs, ys)))
        gaps = [float(p[2]) for p in pts if len(p) >= 3]
        if span < 3:
            score += 25; why.append("pointer barely moved")
        if steps > 3 and dur and steps / max(dur, 1) > 1.2:
            score += 20; why.append("pointer moved faster than a hand can")
        if gaps:
            d = [b - a for a, b in zip(gaps, gaps[1:]) if b >= a]
            if d and max(d) - min(d) < 2:
                score += 25; why.append("pointer timing is perfectly uniform, which hands are not")
            if any(b < a for a, b in zip(gaps, gaps[1:])):
                score += 15; why.append("pointer timestamps go backwards")
        for i in range(2, len(xs)):
            v1 = (xs[i - 1] - xs[i - 2], ys[i - 1] - ys[i - 2])
            v2 = (xs[i] - xs[i - 1], ys[i] - ys[i - 1])
            if (v1[0] * v2[1] - v1[1] * v2[0]) != 0:
                turns += 1
        rich_path = jitter >= 6 and turns >= 2 and span >= 20
        if rich_path:
            score -= 30; why.append("pointer path curves like a hand")
        elif jitter >= 4 and turns == 0 and span > 60:
            score += 30; why.append("pointer path is a perfect straight line")
    elif pts:
        # a phone tap produces almost no movement, so only desktop pays this penalty
        if not s.get("touch"):
            score += 25; why.append("too few pointer samples to look like a hand")
    if keys:
        score -= 10; why.append("keyboard interaction present")
    # solving this challenge means typing an answer; no typing and no hand-like path is not a person
    if not keys and not rich_path:
        fail("no typing and no hand-like pointer path")
    if dwell >= 1200:
        score -= 10
    elif dwell and dwell < 600:
        score += 15; why.append("page was open for less than a second")
    if s.get("visible") is False:
        score += 10; why.append("page was hidden while being solved")
    rep = meta.get("reputation") or {}
    ip_risk = int(rep.get("risk") or 0)
    if ip_risk >= 50:
        fail("address reputation is poor: " + "; ".join(rep.get("reasons") or [])[:120])
    elif ip_risk >= 30:
        score += 25; why.append("address looks like a hosting network, not a consumer line")
    elif ip_risk >= 15:
        score += 10; why.append("address has a weak reputation signal")
    if rep.get("classification") == "anonymizer":
        fail("request came from a known anonymising proxy")
    score = max(0, min(100, score))
    if fails:
        return {"score": 100, "verdict": "bot", "kind": kind or "script",
                "reasons": fails + why}
    verdict = "bot" if score >= 70 else "suspicious" if score >= PASS_SCORE else "human"
    return {"score": score, "verdict": verdict, "kind": kind, "reasons": why or ["nothing suspicious"]}
