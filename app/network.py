"""Stew Network: SSRF-safe fetch proxy, DNS lookup, and request-capture inboxes for testing webhooks."""
import asyncio, ipaddress, json, secrets, socket, time, httpx
from urllib.parse import urlsplit
from . import db

class Blocked(ValueError): pass

def _check(url: str):
    u = urlsplit(url)
    if u.scheme not in ("http", "https"): raise Blocked("Only http and https URLs are allowed")
    host = u.hostname or ""
    if not host or host in ("localhost",) or host.endswith((".internal", ".local")):
        raise Blocked("That host is not reachable from Stew Network")
    try:
        for fam, _, _, _, sa in socket.getaddrinfo(host, u.port or (443 if u.scheme == "https" else 80)):
            ip = ipaddress.ip_address(sa[0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                raise Blocked("Private and internal addresses are blocked")
    except socket.gaierror:
        raise Blocked("Host does not resolve")

async def fetch(url, method="GET", headers=None, body=None, timeout=15):
    await asyncio.to_thread(_check, url)
    async with httpx.AsyncClient(timeout=min(timeout, 25), follow_redirects=False) as c:
        r = await c.request(method.upper(), url, headers=headers, content=(json.dumps(body) if isinstance(body, (dict, list)) else body))
        if r.is_redirect and r.headers.get("location"):
            nxt = str(httpx.URL(url).join(r.headers["location"]))
            await asyncio.to_thread(_check, nxt)
            r = await c.request(method.upper(), nxt, headers=headers)
    return {"status": r.status_code, "headers": dict(list(r.headers.items())[:40]), "body": r.text[:60000]}

async def dns(name: str):
    def go():
        out = {"name": name, "a": [], "aaaa": []}
        for fam, key in ((socket.AF_INET, "a"), (socket.AF_INET6, "aaaa")):
            try: out[key] = sorted({x[4][0] for x in socket.getaddrinfo(name, None, fam)})
            except socket.gaierror: pass
        return out
    return await asyncio.to_thread(go)

def inbox_create(aid):
    iid = "in_" + secrets.token_hex(5)
    db.run("INSERT OR REPLACE INTO kv(account_id,k,v,expires) VALUES(?,?,?,?)",
           [aid, f"__inbox:{iid}", json.dumps({"created": int(time.time())}), int(time.time()) + 86400 * 7])
    return iid

def inbox_capture(iid, entry):
    row = db.one("SELECT account_id FROM kv WHERE k=?", [f"__inbox:{iid}"])
    if not row: return False
    db.run("INSERT INTO kv(account_id,k,v,expires) VALUES(?,?,?,?)",
           [row["account_id"], f"__inboxmsg:{iid}:{int(time.time()*1000)}", json.dumps(entry), int(time.time()) + 86400 * 7])
    return True

def inbox_read(aid, iid, limit=50):
    rows = db.rows("SELECT k,v FROM kv WHERE account_id=? AND k LIKE ? ORDER BY k DESC LIMIT ?", [aid, f"__inboxmsg:{iid}:%", limit])
    return [json.loads(r["v"]) for r in rows]
