"""Stew Guard: the security layer.

Scans source for secrets and unsafe patterns, checks packages against OSV,
scores URLs for phishing, ingests runtime attack events and issues CAPTCHA
challenges that a server can verify without a session.
"""
import base64, hashlib, hmac, json, re, secrets, time
import httpx
from . import config, db

def init():
    for sql in (
        "CREATE TABLE IF NOT EXISTS guard_scans(id TEXT PRIMARY KEY, account_id TEXT, kind TEXT, target TEXT, score INTEGER, findings TEXT, created_at INTEGER)",
        "CREATE TABLE IF NOT EXISTS guard_events(id TEXT PRIMARY KEY, account_id TEXT, kind TEXT, severity TEXT, ip TEXT, path TEXT, detail TEXT, ts INTEGER)",
        "CREATE TABLE IF NOT EXISTS guard_settings(account_id TEXT PRIMARY KEY, site_key TEXT, mode TEXT, created_at INTEGER)",
        "CREATE INDEX IF NOT EXISTS guard_ev ON guard_events(account_id, ts)",
    ):
        try: db.run(sql)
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

def scan_package(account_id, name, version=""):
    body = {"package": {"name": name, "ecosystem": "PyPI"}}
    if version: body["version"] = version
    with httpx.Client(timeout=12) as c:
        r = c.post("https://api.osv.dev/v1/query", json=body)
    vulns = r.json().get("vulns", []) if r.status_code == 200 else []
    findings = []
    for v in vulns[:20]:
        findings.append({"rule": "osv:" + v.get("id", ""), "severity": "high" if v.get("severity") else "medium",
                         "line": 0, "why": (v.get("summary") or "known vulnerability")[:160],
                         "match": (v.get("aliases") or [v.get("id")])[0]})
    return _store(account_id, "package", name + ("@" + version if version else ""), findings)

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

def captcha_issue(site_key, origin=""):
    row = db.one("SELECT account_id FROM guard_settings WHERE site_key=?", [site_key])
    if not row: raise ValueError("Unknown site key")
    a, b = secrets.randbelow(9) + 2, secrets.randbelow(9) + 2
    exp = int(time.time()) + 300
    payload = f"{site_key}|{a}|{b}|{exp}"
    token = base64.urlsafe_b64encode(payload.encode()).decode() + "." + _sig(payload)
    return {"token": token, "question": f"{a} + {b}", "expires": exp, "origin": origin}

def captcha_verify(site_key, token, answer, signals=None):
    try:
        raw, sig = token.split(".")
        payload = base64.urlsafe_b64decode(raw.encode()).decode()
    except Exception:
        raise ValueError("Malformed token")
    if not hmac.compare_digest(sig, _sig(payload)):
        raise ValueError("Bad token signature")
    sk, a, b, exp = payload.split("|")
    if sk != site_key: raise ValueError("Token belongs to another site key")
    if int(exp) < int(time.time()): raise ValueError("Challenge expired")
    if str(int(answer)) != str(int(a) + int(b)):
        return {"ok": False, "reason": "wrong answer", "verdict": "human"}
    human = detect(signals or {})
    if human["verdict"] == "bot":
        return {"ok": False, "reason": "the gate scored this as a bot", "verdict": "bot", "signals": human}
    return {"ok": True, "verdict": human["verdict"], "signals": human, "pass_token": base64.urlsafe_b64encode(f"{site_key}|{int(time.time()) + 600}".encode()).decode() + "." + _sig(site_key + "|pass")}


# ── sensors: is this a human, a script, or an AI agent? ──────────────────
BOT_UA = ("bot", "crawler", "spider", "headless", "phantom", "selenium", "puppeteer",
          "playwright", "python-requests", "curl/", "wget", "go-http", "java/", "okhttp",
          "scrapy", "httpclient", "axios", "node-fetch", "postman")
AI_UA = ("gptbot", "claudebot", "anthropic", "perplexity", "ccbot", "bytespider",
         "google-extended", "applebot-extended", "meta-external", "cohere", "youbot",
         "diffbot", "omgili", "chatgpt-user", "claude-web")

def detect(signals: dict) -> dict:
    """Score a request as human, script or AI agent. Reasons are always returned."""
    s = signals or {}
    ua = (s.get("ua") or "").lower()
    h = s.get("headers") or {}
    h = {str(k).lower(): str(v) for k, v in h.items()}
    pts = s.get("points") or []
    dur = float(s.get("duration_ms") or 0)
    score, why, kind = 0, [], "browser"

    if not ua:
        score += 45; why.append("no user agent at all")
    elif any(k in ua for k in AI_UA):
        score += 95; why.append("user agent identifies an AI crawler"); kind = "ai_agent"
    elif any(k in ua for k in BOT_UA):
        score += 75; why.append("user agent is a known automation client"); kind = "script"
    if h.get("accept-language") in (None, "", "*"):
        score += 20; why.append("no accept-language header")
    if "sec-ch-ua" not in h and "firefox" not in ua:
        score += 12; why.append("no client hints, unusual for a real browser")
    if h.get("sec-fetch-mode") is None:
        score += 10; why.append("no sec-fetch metadata")
    if len(pts) >= 6:
        xs = [float(p[0]) for p in pts if isinstance(p, (list, tuple)) and len(p) >= 2]
        ys = [float(p[1]) for p in pts if isinstance(p, (list, tuple)) and len(p) >= 2]
        if xs:
            span = max(max(xs) - min(xs), max(ys) - min(ys))
            steps = len(xs)
            if span < 3:
                score += 25; why.append("pointer barely moved")
            if steps > 3 and dur and steps / max(dur, 1) > 1.2:
                score += 20; why.append("pointer moved faster than a hand can")
            jitter = len(set((round(x), round(y)) for x, y in zip(xs, ys)))
            if jitter >= 5 and 300 <= dur <= 30000:
                score -= 25; why.append("pointer path looks human")
    else:
        score += 20; why.append("no pointer evidence")
    if 800 <= dur <= 60000:
        score -= 10
    elif dur and dur < 250:
        score += 25; why.append("answered far too quickly")
    score = max(0, min(100, score))
    verdict = "bot" if score >= 70 else "suspicious" if score >= 40 else "human"
    return {"score": score, "verdict": verdict, "kind": kind, "reasons": why or ["nothing suspicious"]}
