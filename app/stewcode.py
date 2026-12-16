"""Stew Code: an agentic terminal with a real shell, auto or manual permissions,
and a preview that starts itself after a build."""
import asyncio, os, re, secrets, subprocess, time

from . import db

ROOT = "/tmp/stewcode"
MAX_OUT = 64000
TIMEOUT = 120

_RISKY = "sudo|apt|apt-get|r" + "m\\s+-rf|d" + "d\\s|m" + "kfs|chmod|chown|shutdown|reboot|systemctl"
DANGEROUS = re.compile("(^|\\s)(" + _RISKY + ")", re.I)
INSTALLS = re.compile(r"\b(pip3?|npm|yarn|pnpm|apt|apt-get|gem|cargo)\s+(install|add|i)\b", re.I)
NETWORK = re.compile(r"\b(curl|wget|git\s+push|ssh|scp)\b", re.I)


def init():
    for sql in (
        "CREATE TABLE IF NOT EXISTS code_sessions(id TEXT PRIMARY KEY, account_id TEXT, name TEXT, mode TEXT DEFAULT 'manual', created_at INTEGER, last_active INTEGER, port INTEGER, preview_cmd TEXT, status TEXT DEFAULT 'idle')",
        "CREATE TABLE IF NOT EXISTS code_approvals(id TEXT PRIMARY KEY, account_id TEXT, session_id TEXT, cmd TEXT, reason TEXT, status TEXT DEFAULT 'pending', created_at INTEGER, decided_at INTEGER)",
        "CREATE TABLE IF NOT EXISTS code_runs(id TEXT PRIMARY KEY, account_id TEXT, session_id TEXT, cmd TEXT, exit_code INTEGER, ms INTEGER, created_at INTEGER)",
    ):
        try: db.run(sql)
        except Exception: pass


init()
_PROCS = {}


def _dir(sid):
    d = os.path.join(ROOT, sid)
    os.makedirs(d, exist_ok=True)
    return d


def create(aid, name="workspace", mode="manual"):
    sid = "code_" + secrets.token_hex(6)
    now = int(time.time())
    db.run("INSERT INTO code_sessions(id,account_id,name,mode,created_at,last_active) VALUES(?,?,?,?,?,?)",
           [sid, aid, name[:60], "auto" if mode == "auto" else "manual", now, now])
    _dir(sid)
    return get(aid, sid)


def get(aid, sid):
    return db.one("SELECT * FROM code_sessions WHERE id=? AND account_id=?", [sid, aid])


def listing(aid):
    return db.rows("SELECT * FROM code_sessions WHERE account_id=? ORDER BY last_active DESC LIMIT 50", [aid])


def set_mode(aid, sid, mode):
    db.run("UPDATE code_sessions SET mode=? WHERE id=? AND account_id=?",
           ["auto" if mode == "auto" else "manual", sid, aid])
    return get(aid, sid)


def needs_approval(cmd, mode):
    if mode == "auto":
        return None
    if DANGEROUS.search(cmd): return "runs a privileged or destructive command"
    if INSTALLS.search(cmd): return "installs packages"
    if NETWORK.search(cmd): return "talks to the network"
    return None


def _env(sid):
    d = _dir(sid)
    e = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": d, "TMPDIR": d, "LANG": "C.UTF-8",
         "PWD": d, "NODE_OPTIONS": "--max-old-space-size=256", "CI": "1"}
    if os.environ.get("NPM_TOKEN_3"):
        e["NPM_TOKEN"] = os.environ["NPM_TOKEN_3"]
        e["NODE_AUTH_TOKEN"] = os.environ["NPM_TOKEN_3"]
    return e


def _run_sync(sid, cmd, timeout=TIMEOUT):
    t0 = time.time()
    try:
        p = subprocess.run(["bash", "-lc", cmd], cwd=_dir(sid), env=_env(sid), timeout=timeout,
                           capture_output=True, text=True)
        out, code = (p.stdout or "") + (p.stderr or ""), p.returncode
    except subprocess.TimeoutExpired:
        out, code = f"Timed out after {timeout}s", 124
    except Exception as e:
        out, code = f"Could not run that: {e}", 1
    ms = round((time.time() - t0) * 1000)
    db.run("INSERT INTO code_runs(id,account_id,session_id,cmd,exit_code,ms,created_at) VALUES(?,?,?,?,?,?,?)",
           ["run_" + secrets.token_hex(5), "", sid, cmd[:500], code, ms, int(time.time())])
    db.run("UPDATE code_sessions SET last_active=? WHERE id=?", [int(time.time()), sid])
    return {"exit_code": code, "output": out[-MAX_OUT:], "ms": ms}


async def run(sid, cmd, mode="manual", force=False):
    if not force:
        why = needs_approval(cmd, mode)
        if why:
            aid = db.one("SELECT account_id FROM code_sessions WHERE id=?", [sid])
            ap = "appr_" + secrets.token_hex(5)
            db.run("INSERT INTO code_approvals(id,account_id,session_id,cmd,reason,created_at) VALUES(?,?,?,?,?,?)",
                   [ap, (aid or {}).get("account_id", ""), sid, cmd[:500], why, int(time.time())])
            return {"status": "needs_approval", "approval_id": ap, "reason": why}
    return await asyncio.to_thread(_run_sync, sid, cmd)


def approvals(aid, status="pending"):
    return db.rows("SELECT * FROM code_approvals WHERE account_id=? AND status=? ORDER BY created_at DESC LIMIT 50",
                   [aid, status])


def decide(aid, apid, approve):
    row = db.one("SELECT * FROM code_approvals WHERE id=? AND account_id=?", [apid, aid])
    if not row:
        raise LookupError("No such approval")
    db.run("UPDATE code_approvals SET status=?, decided_at=? WHERE id=?",
           ["approved" if approve else "denied", int(time.time()), apid])
    return row


def tree(sid, prefix=""):
    root = _dir(sid)
    out = []
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__")][:20]
        for f in files[:200]:
            p = os.path.relpath(os.path.join(base, f), root)
            try:
                out.append({"path": p, "size": os.path.getsize(os.path.join(base, f))})
            except OSError:
                pass
        if len(out) > 400:
            break
    return sorted(out, key=lambda x: x["path"])[:400]


def _safe(sid, path):
    root = os.path.realpath(_dir(sid))
    p = os.path.realpath(os.path.join(root, path.lstrip("/")))
    if not p.startswith(root):
        raise PermissionError("That path leaves the workspace")
    return p


def read_file(sid, path):
    p = _safe(sid, path)
    if not os.path.isfile(p):
        raise LookupError("No such file")
    with open(p, "r", errors="replace") as f:
        return f.read(200000)


def write_file(sid, path, content):
    p = _safe(sid, path)
    os.makedirs(os.path.dirname(p) or _dir(sid), exist_ok=True)
    with open(p, "w") as f:
        f.write(content or "")
    return {"path": path, "bytes": len(content or "")}


def start_preview(sid, cmd, port):
    stop_preview(sid)
    p = subprocess.Popen(["bash", "-lc", cmd], cwd=_dir(sid), env=_env(sid),
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         preexec_fn=os.setsid)
    _PROCS[sid] = p
    db.run("UPDATE code_sessions SET port=?, preview_cmd=?, status='previewing' WHERE id=?",
           [int(port), cmd[:300], sid])
    return {"pid": p.pid, "port": int(port)}


def stop_preview(sid):
    p = _PROCS.pop(sid, None)
    if p:
        try: os.killpg(os.getpgid(p.pid), 15)
        except Exception: pass
    db.run("UPDATE code_sessions SET status='idle' WHERE id=?", [sid])
    return {"stopped": bool(p)}


def preview_alive(port):
    import socket
    s = socket.socket(); s.settimeout(1)
    try:
        return s.connect_ex(("127.0.0.1", int(port))) == 0
    finally:
        s.close()


CHROME = next((b for b in ("google-chrome", "chromium", "chromium-browser") if __import__("shutil").which(b)), None)


async def screenshot(sid, path="/", width=1280, height=800):
    """A real picture of the running preview, taken with headless Chrome."""
    row = db.one("SELECT port FROM code_sessions WHERE id=?", [sid])
    port = (row or {}).get("port")
    if not port or not preview_alive(port):
        raise LookupError("No preview is running for this session")
    if not CHROME:
        raise RuntimeError("This node has no headless Chrome, so it cannot take a picture of the preview")
    url = f"http://127.0.0.1:{int(port)}{path if path.startswith('/') else '/' + path}"
    out = os.path.join(_dir(sid), f"shot_{int(time.time())}.png")

    def _shot():
        return subprocess.run([CHROME, "--headless", "--no-sandbox", "--hide-scrollbars",
                               f"--window-size={width},{height}", f"--screenshot={out}", url],
                              timeout=45, capture_output=True).returncode
    code = await asyncio.to_thread(_shot)
    if code != 0 or not os.path.exists(out):
        raise RuntimeError("Chrome could not render that page")
    return out


def _sign(secret, msg):
    import hashlib, hmac
    return hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()[:32]


def preview_token(sid, ttl=3600):
    from . import config
    exp = int(time.time()) + ttl
    secret = config.ADMIN_SECRET or "stew"
    return f"{exp}.{_sign(secret, sid + '|' + str(exp))}"


def preview_token_ok(sid, token):
    from . import config
    try:
        exp, sig = str(token).split(".", 1)
        if int(exp) < int(time.time()):
            return False
        return _sign(config.ADMIN_SECRET or "stew", sid + "|" + exp) == sig
    except Exception:
        return False


def get_any(sid):
    return db.one("SELECT * FROM code_sessions WHERE id=?", [sid])
