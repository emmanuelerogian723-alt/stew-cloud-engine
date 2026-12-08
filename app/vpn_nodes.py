"""VPN node registry and health.

WireGuard speaks UDP and has no health endpoint, so a node counts as live only
when the small Stew node agent we install beside it answers /health and reports
a running interface with a real peer count. Nothing is marked live on faith.
"""
import json, secrets, time
import httpx
from . import db

AGENT_PORT = 9100
PROBE_TTL = 60
_cache = {"at": 0, "data": {}}


def init():
    for sql in (
        "CREATE TABLE IF NOT EXISTS vpn_nodes(id TEXT PRIMARY KEY, country TEXT, host TEXT, port INTEGER, pubkey TEXT, status TEXT, capacity INTEGER, created_at INTEGER)",
    ):
        try:
            db.run(sql)
        except Exception:
            pass
    for col, ddl in (("agent_port", "ALTER TABLE vpn_nodes ADD COLUMN agent_port INTEGER DEFAULT 9100"),
                     ("last_ok", "ALTER TABLE vpn_nodes ADD COLUMN last_ok INTEGER DEFAULT 0"),
                     ("last_check", "ALTER TABLE vpn_nodes ADD COLUMN last_check INTEGER DEFAULT 0"),
                     ("dns", "ALTER TABLE vpn_nodes ADD COLUMN dns INTEGER DEFAULT 0")):
        try:
            db.run(ddl)
        except Exception:
            pass


init()


def probe(node: dict) -> dict:
    """Ask the node agent whether the tunnel is really up."""
    host = node.get("host")
    port = int(node.get("agent_port") or AGENT_PORT)
    started = time.time()
    out = {"id": node.get("id"), "country": node.get("country"), "host": host,
           "endpoint": f"{host}:{node.get('port')}", "ok": False, "reason": None}
    if not host:
        out["reason"] = "node has no host recorded"
        return out
    try:
        with httpx.Client(timeout=6) as c:
            r = c.get(f"http://{host}:{port}/health")
        if r.status_code != 200:
            out["reason"] = f"agent answered {r.status_code}"
            return out
        d = r.json()
        out.update({"wg": bool(d.get("wg")), "peers": d.get("peers"),
                    "uptime_s": d.get("uptime_s"), "version": d.get("version")})
        if not d.get("wg"):
            out["reason"] = "WireGuard interface is not running on this node"
            return out
        out["ok"] = True
    except Exception as e:
        out["reason"] = f"agent unreachable ({type(e).__name__})"
    finally:
        out["latency_ms"] = int((time.time() - started) * 1000)
    return out


def _remember(node_id: str, ok: bool):
    try:
        db.run("UPDATE vpn_nodes SET last_ok=?, last_check=? WHERE id=?",
               [1 if ok else 0, int(time.time()), node_id])
    except Exception:
        pass


def nodes(refresh: bool = False) -> dict:
    """Every registered node with a real probe result, cached for a minute."""
    if not refresh and _cache["data"] and time.time() - _cache["at"] < PROBE_TTL:
        return _cache["data"]
    rows = db.rows("SELECT id,country,host,port,pubkey,status,capacity,created_at,agent_port,last_ok,last_check "
                   "FROM vpn_nodes ORDER BY created_at DESC")
    probed = []
    for r in rows:
        p = probe(r)
        _remember(r["id"], p["ok"])
        probed.append({**r, "probe": p, "live": p["ok"]})
    data = {"nodes": probed, "live": sum(1 for n in probed if n["live"]), "total": len(probed)}
    _cache.update({"at": time.time(), "data": data})
    return data


def check_one(node_id: str) -> dict:
    row = db.one("SELECT id,country,host,port,pubkey,status,agent_port FROM vpn_nodes WHERE id=?", [node_id])
    if not row:
        raise LookupError("No such node")
    p = probe(row)
    _remember(node_id, p["ok"])
    _cache["at"] = 0
    return p


def info(host: str, agent_port: int = AGENT_PORT, timeout: float = 6.0) -> dict:
    """Ask the node agent for its own public key and listen port."""
    with httpx.Client(timeout=timeout) as c:
        r = c.get(f"http://{host}:{int(agent_port)}/info")
    r.raise_for_status()
    return r.json()


def register(country: str, host: str, port: int, pubkey: str, capacity: int = 200,
             agent_port: int = AGENT_PORT) -> dict:
    """A node is stored as pending until its agent proves the tunnel is up.

    The public key can be left empty: the agent reports its own key, so a node is
    registered from its address alone.
    """
    dns_ok = 0
    if not pubkey:
        try:
            got = info(host, agent_port)
            pubkey = got.get("pubkey") or ""
            port = int(port or got.get("port") or 51820)
            dns_ok = 1 if got.get("dns") else 0
        except Exception as e:  # noqa: BLE001
            raise ValueError(f"Could not read the node's public key from its agent ({type(e).__name__}). "
                             f"Check that TCP {agent_port} is open.") from e
    nid = "node_" + secrets.token_hex(5)
    db.run("INSERT INTO vpn_nodes(id,country,host,port,pubkey,status,capacity,created_at,agent_port,dns) "
           "VALUES(?,?,?,?,?,?,?,?,?,?)",
           [nid, country, host, int(port), pubkey, "pending", int(capacity), int(time.time()), int(agent_port), dns_ok])
    p = probe({"id": nid, "country": country, "host": host, "port": port, "agent_port": agent_port})
    status = "live" if p["ok"] else "pending"
    db.run("UPDATE vpn_nodes SET status=? WHERE id=?", [status, nid])
    _cache["at"] = 0
    return {"id": nid, "country": country, "endpoint": f"{host}:{port}", "status": status, "probe": p}


def live_node_by_id(node_id: str) -> dict | None:
    """A specific node, usable only if it still answers. Peers are pinned to one."""
    if not node_id:
        return None
    row = db.one("SELECT id,country,host,port,pubkey,agent_port,dns FROM vpn_nodes WHERE id=?", [node_id])
    if not row:
        return None
    return row if probe(row)["ok"] else None


def live_node(country: str) -> dict | None:
    """A node is usable only if its agent answered within the cache window."""
    row = db.one("SELECT id,country,host,port,pubkey,agent_port FROM vpn_nodes "
                 "WHERE country=? AND status='live' ORDER BY created_at DESC", [country])
    if not row:
        return None
    return row if probe(row)["ok"] else None
