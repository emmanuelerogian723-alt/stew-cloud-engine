"""Network engineering tools: the checks telcos, ISPs and platform teams run daily."""
import ipaddress, json, smtplib, socket, ssl, time
import httpx

def _doh(name, rtype):
    with httpx.Client(timeout=8) as c:
        r = c.get("https://cloudflare-dns.com/dns-query", params={"name": name, "type": rtype},
                  headers={"accept": "application/dns-json"})
    if r.status_code != 200:
        return []
    return [a.get("data", "").strip('"') for a in r.json().get("Answer", [])]

def email_auth(domain: str) -> dict:
    """SPF, DMARC and DKIM posture: the first thing a mail-heavy company gets wrong."""
    spf = [t for t in _doh(domain, "TXT") if t.lower().startswith("v=spf1")]
    dmarc = [t for t in _doh("_dmarc." + domain, "TXT") if "v=dmarc1" in t.lower()]
    dkim = []
    for sel in ("default", "google", "selector1", "selector2", "k1", "mail"):
        rec = [t for t in _doh(f"{sel}._domainkey.{domain}", "TXT") if "p=" in t]
        if rec:
            dkim.append({"selector": sel, "present": True})
    issues = []
    if not spf: issues.append("No SPF record: anyone can spoof this domain")
    elif "all" not in " ".join(spf).lower(): issues.append("SPF has no all mechanism")
    elif "-all" not in " ".join(spf): issues.append("SPF ends in ~all, spoofed mail is only marked")
    if not dmarc: issues.append("No DMARC record: no policy for failing mail")
    else:
        p = [x for x in dmarc[0].split(";") if x.strip().lower().startswith("p=")]
        if p and p[0].strip().lower() in ("p=none",):
            issues.append("DMARC policy is none: reports only, nothing is blocked")
    if not dkim: issues.append("No DKIM selector answered for common names")
    score = max(0, 100 - 25 * len(issues))
    return {"domain": domain, "spf": spf, "dmarc": dmarc, "dkim": dkim, "issues": issues, "score": score}

def rdap(query: str) -> dict:
    """Registration and routing facts without a whois client."""
    kind = "ip" if _is_ip(query) else "domain"
    url = f"https://rdap.org/{kind}/{query}"
    with httpx.Client(timeout=10, follow_redirects=True) as c:
        r = c.get(url, headers={"accept": "application/rdap+json"})
    if r.status_code != 200:
        raise ValueError(f"RDAP answered {r.status_code}")
    d = r.json()
    events = {e.get("eventAction"): e.get("eventDate") for e in d.get("events", [])}
    return {"query": query, "type": kind, "name": d.get("name") or d.get("handle"),
            "status": d.get("status", []), "registered": events.get("registration"),
            "changed": events.get("last changed"), "expires": events.get("expiration"),
            "nameservers": [n.get("ldhName") for n in d.get("nameservers", [])],
            "cidr": d.get("cidr0_cidrs", [])[:6]}

def _is_ip(s: str) -> bool:
    try: ipaddress.ip_address(s); return True
    except ValueError: return False

def subnet(cidr: str) -> dict:
    net = ipaddress.ip_network(cidr, strict=False)
    hosts = list(net.hosts()) if net.num_addresses > 2 else [net.network_address]
    return {"cidr": str(net), "version": net.version, "network": str(net.network_address),
            "broadcast": str(net.broadcast_address) if net.version == 4 else None,
            "netmask": str(net.netmask), "prefix": net.prefixlen, "addresses": net.num_addresses,
            "usable": max(0, net.num_addresses - 2) if net.version == 4 else net.num_addresses,
            "first_host": str(hosts[0]) if hosts else None, "last_host": str(hosts[-1]) if hosts else None,
            "private": net.is_private, "global": net.is_global}

def smtp_banner(host: str, port: int = 25, timeout: float = 6) -> dict:
    t0 = time.time()
    try:
        with smtplib.SMTP(host, port, timeout=timeout) as s:
            code, msg = s.ehlo()
            return {"host": host, "port": port, "reachable": True, "code": code,
                    "banner": msg.decode(errors="replace")[:300], "ms": round((time.time() - t0) * 1000)}
    except Exception as e:
        return {"host": host, "port": port, "reachable": False, "error": str(e)[:160],
                "ms": round((time.time() - t0) * 1000)}

def ttfb(url: str) -> dict:
    """Where the milliseconds go: DNS, connect, TLS, first byte."""
    from urllib.parse import urlparse
    p = urlparse(url if "://" in url else "https://" + url)
    host = p.hostname; port = p.port or (443 if p.scheme == "https" else 80)
    t0 = time.time()
    infos = socket.getaddrinfo(host, port)
    t_dns = (time.time() - t0) * 1000
    ip = infos[0][4][0]
    t1 = time.time(); sock = socket.create_connection((ip, port), timeout=8)
    t_conn = (time.time() - t1) * 1000
    t_tls = 0.0
    if p.scheme == "https":
        t2 = time.time()
        sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        t_tls = (time.time() - t2) * 1000
    t3 = time.time()
    with httpx.Client(timeout=15, verify=False) as c:
        r = c.get(url, follow_redirects=True)
    t_total = (time.time() - t3) * 1000
    sock.close()
    return {"url": url, "ip": ip, "status": r.status_code, "dns_ms": round(t_dns, 1),
            "connect_ms": round(t_conn, 1), "tls_ms": round(t_tls, 1), "request_ms": round(t_total, 1),
            "bytes": len(r.content), "server": r.headers.get("server", ""),
            "cache": r.headers.get("cf-cache-status") or r.headers.get("x-cache", "")}

def bulk_dns(names: list[str]) -> dict:
    out = {}
    for n in names[:25]:
        try:
            out[n] = {"a": _doh(n, "A")[:3], "mx": _doh(n, "MX")[:3], "ns": _doh(n, "NS")[:3]}
        except Exception as e:
            out[n] = {"error": str(e)[:80]}
    return {"results": out, "count": len(out)}
