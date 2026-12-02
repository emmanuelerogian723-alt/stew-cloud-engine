"""Stew Network: DNS, IP intelligence, reachability checks and a server-side fetch.
Every call runs from the platform edge, so a client sees the internet the way we do.
"""
import json, socket, time
import httpx

def dns(name: str) -> dict:
    out = {"name": name, "a": [], "aaaa": [], "cname": None, "mx": [], "txt": []}
    try:
        for fam, _, _, _, sock in socket.getaddrinfo(name, None):
            ip = sock[0]
            key = "a" if fam == socket.AF_INET else "aaaa"
            if ip not in out[key]:
                out[key].append(ip)
    except Exception as e:
        out["error"] = str(e)[:120]
    try:
        out["reverse"] = socket.gethostbyaddr(out["a"][0])[0] if out["a"] else None
    except Exception:
        out["reverse"] = None
    return out

def ip_info(ip: str) -> dict:
    if not ip or ip.startswith(("10.", "192.168.", "127.")):
        return {"ip": ip, "private": True}
    try:
        r = httpx.get(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,timezone,query", timeout=6)
        return r.json()
    except Exception as e:
        return {"ip": ip, "error": str(e)[:100]}

def check(url: str) -> dict:
    t0 = time.time()
    try:
        r = httpx.get(url, timeout=12, follow_redirects=True)
        return {"url": url, "status": r.status_code, "ms": round((time.time() - t0) * 1000, 1),
                "bytes": len(r.content), "content_type": r.headers.get("content-type", ""),
                "tls": r.url.scheme == "https", "final_url": str(r.url)}
    except Exception as e:
        return {"url": url, "status": None, "ms": round((time.time() - t0) * 1000, 1), "error": str(e)[:140]}

def fetch(url: str, limit: int = 20000) -> dict:
    r = httpx.get(url, timeout=15, follow_redirects=True)
    body = r.text[:limit]
    return {"url": str(r.url), "status": r.status_code, "headers": dict(list(r.headers.items())[:12]),
            "bytes": len(r.content), "body": body}


# ── resolver, ports, TLS and the signed proxy ─────────────────────────────
import socket as _socket, ssl as _ssl, datetime as _dt

DOH = "https://cloudflare-dns.com/dns-query"

def resolve(name: str, rtype: str = "A") -> dict:
    rtype = rtype.upper()
    if rtype not in ("A", "AAAA", "MX", "TXT", "CNAME", "NS"):
        raise ValueError("type must be A, AAAA, MX, TXT, CNAME or NS")
    with httpx.Client(timeout=8) as c:
        r = c.get(DOH, params={"name": name, "type": rtype}, headers={"accept": "application/dns-json"})
    if r.status_code != 200:
        raise ValueError(f"resolver said {r.status_code}")
    d = r.json()
    ans = [{"type": a.get("type"), "ttl": a.get("TTL"), "data": a.get("data")} for a in d.get("Answer", [])]
    return {"name": name, "type": rtype, "answers": ans, "status": d.get("Status")}

def port(host: str, p: int) -> dict:
    p = int(p)
    if not (1 <= p <= 65535): raise ValueError("port out of range")
    t0 = time.time()
    try:
        with _socket.create_connection((host, p), timeout=4):
            return {"host": host, "port": p, "open": True, "ms": round((time.time()-t0)*1000, 1)}
    except Exception as e:
        return {"host": host, "port": p, "open": False, "error": str(e)[:80], "ms": round((time.time()-t0)*1000, 1)}

def tls(host: str) -> dict:
    ctx = _ssl.create_default_context()
    with _socket.create_connection((host, 443), timeout=6) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
        cert = ss.getpeercert()
        exp = _dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        issuer = dict(x[0] for x in cert["issuer"])
        return {"host": host, "issuer": issuer.get("organizationName", ""),
                "expires": exp.strftime("%Y-%m-%d"),
                "days_left": (exp - _dt.datetime.utcnow()).days,
                "san": [v for k, v in cert.get("subjectAltName", [])][:12],
                "tls": ss.version()}
