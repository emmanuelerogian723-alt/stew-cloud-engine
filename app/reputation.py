"""IP and ASN reputation for Stew Guard.

Sources are public and keyless: ipwho.is for ASN, organisation and geography,
the Tor Project bulk exit list for anonymisers. Answers are cached so a page
hit does not cost a lookup, and a failed source is reported as a failed source
rather than quietly scored as clean.
"""
import ipaddress, json, time
import httpx
from . import config, db

CACHE_TTL = 86400
TOR_TTL = 21600
ASN_EVENT_DAYS = 7

# classification vocabularies, matched against the ASN organisation name
DATACENTER = ("amazon", "aws", "google", "microsoft", "azure", "digitalocean", "ovh",
              "hetzner", "linode", "akamai", "cloudflare", "oracle", "alibaba", "tencent",
              "m247", "leaseweb", "contabo", "vultr", "render", "vercel", "fastly",
              "colocation", "colo", "hosting", "server", "cloud", "data center",
              "datacenter", "vps", "dedicated", "choopa", "psychz", "quadranet",
              "hostwinds", "ionos", "scaleway", "upcloud", "equinix", "gcore", "servers.com")
MOBILE = ("mtn", "airtel", "glo ", "globacom", "9mobile", "vodacom", "safaricom", "orange",
          "vodafone", "tigo", "mobile", "gsm", "wireless", "cellular", "telecom",
          "telekom", "etisalat", "zain", "cell c", "telkom", "starlink")
EDUCATION = ("university", "college", "school", "academy", "research network", "renater", "geant")
GOVERNMENT = ("government", "ministry", "municipal", "federal", "state of", "gov ")

_tor_cache = {"at": 0, "ips": set()}


def init():
    for sql in (
        "CREATE TABLE IF NOT EXISTS guard_ip_cache(ip TEXT PRIMARY KEY, payload TEXT, ts INTEGER)",
        "CREATE TABLE IF NOT EXISTS guard_ip_blocks(ip TEXT PRIMARY KEY, account_id TEXT, reason TEXT, ts INTEGER, until INTEGER)",
    ):
        try:
            db.run(sql)
        except Exception:
            pass


init()


def _now():
    return int(time.time())


def _private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_reserved or a.is_link_local
    except ValueError:
        return None


def tor_exits():
    """The Tor Project publishes the current exit list; it needs no key."""
    if _tor_cache["ips"] and _now() - _tor_cache["at"] < TOR_TTL:
        return _tor_cache["ips"]
    try:
        with httpx.Client(timeout=12) as c:
            r = c.get("https://check.torproject.org/torbulkexitlist")
            if r.status_code == 200:
                _tor_cache["ips"] = {ln.strip() for ln in r.text.splitlines() if ln.strip()}
                _tor_cache["at"] = _now()
    except Exception:
        pass
    return _tor_cache["ips"]


def _classify(org: str, isp: str) -> str:
    blob = f"{org} {isp}".lower()
    if any(k in blob for k in DATACENTER):
        return "datacenter"
    if any(k in blob for k in MOBILE):
        return "mobile"
    if any(k in blob for k in EDUCATION):
        return "education"
    if any(k in blob for k in GOVERNMENT):
        return "government"
    return "residential" if blob.strip() else "unknown"


def _fetch(ip: str) -> dict:
    out = {"ip": ip, "source": "ipwho.is"}
    try:
        with httpx.Client(timeout=10) as c:
            r = c.get(f"https://ipwho.is/{ip}")
            d = r.json()
        if not d.get("success"):
            out["error"] = d.get("message") or "lookup failed"
            return out
        conn = d.get("connection") or {}
        out.update({
            "asn": conn.get("asn"),
            "org": conn.get("org"),
            "isp": conn.get("isp"),
            "domain": conn.get("domain"),
            "country": d.get("country"),
            "country_code": d.get("country_code"),
            "city": d.get("city"),
            "type": d.get("type"),
        })
        out["classification"] = _classify(str(conn.get("org") or ""), str(conn.get("isp") or ""))
    except Exception as e:
        out["error"] = f"lookup failed: {type(e).__name__}"
    return out


def _cached(ip: str) -> dict | None:
    row = db.one("SELECT payload, ts FROM guard_ip_cache WHERE ip=?", [ip])
    if not row:
        return None
    if _now() - int(row["ts"] or 0) > CACHE_TTL:
        return None
    try:
        return json.loads(row["payload"])
    except Exception:
        return None


def _store(ip: str, payload: dict):
    try:
        db.run("INSERT INTO guard_ip_cache(ip,payload,ts) VALUES(?,?,?) "
               "ON CONFLICT(ip) DO UPDATE SET payload=excluded.payload, ts=excluded.ts",
               [ip, json.dumps(payload), _now()])
    except Exception:
        pass


def asn_abuse(asn: int | None) -> dict:
    """How many bot verdicts this ASN produced recently, from our own events."""
    if not asn:
        return {"events": 0, "bots": 0}
    try:
        rows = db.rows(
            "SELECT kind, COUNT(*) n FROM guard_events WHERE ts>=? AND detail LIKE ? GROUP BY kind",
            [_now() - ASN_EVENT_DAYS * 86400, f"%AS{asn}%"])
        ev = sum(int(r["n"]) for r in rows)
        bots = sum(int(r["n"]) for r in rows if r["kind"] in ("captcha_bot", "captcha_blocked"))
        return {"events": ev, "bots": bots}
    except Exception:
        return {"events": 0, "bots": 0}


def lookup(ip: str, refresh: bool = False) -> dict:
    """Full reputation for one address. Never raises."""
    priv = _private(ip)
    if priv is None:
        return {"ip": ip, "ok": False, "error": "not a valid IP address", "risk": 0}
    if priv:
        return {"ip": ip, "ok": True, "private": True, "classification": "private",
                "risk": 0, "reasons": ["private or loopback address"], "asn": None,
                "org": None, "country": None}

    data = None if refresh else _cached(ip)
    if not data:
        data = _fetch(ip)
        _store(ip, data)

    risk, reasons = 0, []
    cls = data.get("classification") or "unknown"
    if data.get("error"):
        risk += 20
        reasons.append("no ASN information available for this address")
    if cls == "datacenter":
        risk += 35
        reasons.append("hosting or datacenter network, not a consumer connection")
    elif cls == "unknown":
        risk += 20
        reasons.append("network type could not be classified")
    elif cls == "education":
        risk += 10
        reasons.append("shared institutional network")
    elif cls == "mobile":
        reasons.append("mobile carrier network")

    if ip in tor_exits():
        risk += 70
        reasons.append("known Tor exit node")
        cls = "anonymizer"

    blocked = is_blocked(ip)
    if blocked:
        risk = 100
        reasons.append(f"blocked by the owner: {blocked.get('reason') or 'no reason given'}")

    abuse = asn_abuse(data.get("asn"))
    if abuse["bots"] >= 5:
        risk += 25
        reasons.append(f"{abuse['bots']} bot verdicts from AS{data.get('asn')} in the last {ASN_EVENT_DAYS} days")
    elif abuse["bots"]:
        risk += 10
        reasons.append(f"{abuse['bots']} bot verdicts from this ASN recently")

    return {
        "ip": ip, "ok": True, "asn": data.get("asn"), "org": data.get("org"),
        "isp": data.get("isp"), "domain": data.get("domain"),
        "country": data.get("country"), "country_code": data.get("country_code"),
        "city": data.get("city"), "classification": cls,
        "risk": max(0, min(100, risk)), "reasons": reasons,
        "blocked": bool(blocked), "asn_events": abuse,
        "cached": bool(data.get("_cached")),
    }


def block(account_id: str, ip: str, reason: str = "", hours: int = 0) -> dict:
    if _private(ip) is None:
        raise ValueError("not a valid IP address")
    until = _now() + hours * 3600 if hours else 0
    db.run("INSERT INTO guard_ip_blocks(ip,account_id,reason,ts,until) VALUES(?,?,?,?,?) "
           "ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason, until=excluded.until",
           [ip, account_id, reason, _now(), until])
    try:
        db.run("DELETE FROM guard_ip_cache WHERE ip=?", [ip])
    except Exception:
        pass
    return {"ip": ip, "blocked": True, "until": until, "reason": reason}


def unblock(account_id: str, ip: str) -> dict:
    db.run("DELETE FROM guard_ip_blocks WHERE ip=?", [ip])
    try:
        db.run("DELETE FROM guard_ip_cache WHERE ip=?", [ip])
    except Exception:
        pass
    return {"ip": ip, "blocked": False}


def is_blocked(ip: str) -> dict | None:
    row = db.one("SELECT ip, reason, until, ts FROM guard_ip_blocks WHERE ip=?", [ip])
    if not row:
        return None
    if int(row["until"] or 0) and int(row["until"]) < _now():
        return None
    return row


def blocks(account_id: str) -> dict:
    rows = db.rows("SELECT ip, reason, until, ts FROM guard_ip_blocks WHERE account_id=? ORDER BY ts DESC LIMIT 200",
                   [account_id])
    return {"blocks": rows}


def ip_signals(ip: str) -> dict:
    """Cheap, cached risk used on every CAPTCHA verify."""
    if not ip or _private(ip) is not False:
        return {"risk": 0, "blocked": False, "classification": "private", "asn": None, "reasons": []}
    rep = lookup(ip)
    return {"risk": rep.get("risk", 0), "blocked": bool(rep.get("blocked")),
            "classification": rep.get("classification"), "asn": rep.get("asn"),
            "reasons": rep.get("reasons", [])}


def threats(account_id: str) -> dict:
    """Aggregates the dashboard shows: who is hitting the gate and from where."""
    since = _now() - ASN_EVENT_DAYS * 86400
    top_ips = db.rows(
        "SELECT ip, COUNT(*) n, MAX(ts) last FROM guard_events "
        "WHERE account_id=? AND ts>=? AND ip<>'' GROUP BY ip ORDER BY n DESC LIMIT 8",
        [account_id, since])
    by_kind = db.rows(
        "SELECT kind, COUNT(*) n FROM guard_events WHERE account_id=? AND ts>=? GROUP BY kind ORDER BY n DESC",
        [account_id, since])
    # enrich the top offenders with their ASN, from cache only so the panel stays fast
    enriched = []
    for r in top_ips:
        rep = _cached(r["ip"]) or {}
        enriched.append({"ip": r["ip"], "events": int(r["n"]), "last": int(r["last"]),
                         "asn": rep.get("asn"), "org": rep.get("org"),
                         "classification": rep.get("classification")})
    asns = {}
    for e in enriched:
        if e["asn"]:
            asns[e["asn"]] = asns.get(e["asn"], 0) + e["events"]
    return {
        "window_days": ASN_EVENT_DAYS,
        "top_ips": enriched,
        "by_kind": [{"kind": r["kind"], "count": int(r["n"])} for r in by_kind],
        "top_asns": sorted(({"asn": k, "events": v} for k, v in asns.items()),
                           key=lambda x: -x["events"])[:6],
        "tor_exits_known": len(tor_exits()),
    }
