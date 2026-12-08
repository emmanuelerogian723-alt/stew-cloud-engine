"""Stew VPN: WireGuard peers, per-country routing, plan limits.

Peers are only issued for a country that has a live node, because a config that
points at nothing is a lie. Register nodes with POST /v1/vpn/nodes (owner only).
"""
import base64, hashlib, json, secrets, time
from . import config, db, plans
from . import vpn_agent, vpn_nodes

COUNTRIES = [
    # Africa first: these are the home markets. No AWS region exists for most of
    # them yet, so they stay honestly "planned" until a node is placed there.
    {"code": "ng", "name": "Nigeria", "city": "Lagos", "lat": 6.52, "lon": 3.37, "min_plan": "free", "aws_region": None},
    {"code": "za", "name": "South Africa", "city": "Johannesburg", "lat": -26.2, "lon": 28.04, "min_plan": "free", "aws_region": "af-south-1"},
    {"code": "ke", "name": "Kenya", "city": "Nairobi", "lat": -1.29, "lon": 36.82, "min_plan": "free", "aws_region": None},
    {"code": "gh", "name": "Ghana", "city": "Accra", "lat": 5.6, "lon": -0.19, "min_plan": "free", "aws_region": None},
    {"code": "eg", "name": "Egypt", "city": "Cairo", "lat": 30.04, "lon": 31.24, "min_plan": "free", "aws_region": None},
    {"code": "ma", "name": "Morocco", "city": "Casablanca", "lat": 33.57, "lon": -7.59, "min_plan": "free", "aws_region": None},
    # Europe
    {"code": "se", "name": "Sweden", "city": "Stockholm", "lat": 59.33, "lon": 18.07, "min_plan": "free", "aws_region": "eu-north-1"},
    {"code": "de", "name": "Germany", "city": "Frankfurt", "lat": 50.11, "lon": 8.68, "min_plan": "free", "aws_region": "eu-central-1"},
    {"code": "gb", "name": "United Kingdom", "city": "London", "lat": 51.5, "lon": -0.12, "min_plan": "free", "aws_region": "eu-west-2"},
    {"code": "fr", "name": "France", "city": "Paris", "lat": 48.86, "lon": 2.35, "min_plan": "builder", "aws_region": "eu-west-3"},
    {"code": "nl", "name": "Netherlands", "city": "Amsterdam", "lat": 52.37, "lon": 4.9, "min_plan": "builder", "aws_region": None},
    {"code": "ie", "name": "Ireland", "city": "Dublin", "lat": 53.35, "lon": -6.26, "min_plan": "builder", "aws_region": "eu-west-1"},
    {"code": "ch", "name": "Switzerland", "city": "Zurich", "lat": 47.37, "lon": 8.54, "min_plan": "builder", "aws_region": "eu-central-2"},
    {"code": "es", "name": "Spain", "city": "Madrid", "lat": 40.42, "lon": -3.7, "min_plan": "builder", "aws_region": "eu-south-2"},
    {"code": "it", "name": "Italy", "city": "Milan", "lat": 45.46, "lon": 9.19, "min_plan": "builder", "aws_region": "eu-south-1"},
    {"code": "pl", "name": "Poland", "city": "Warsaw", "lat": 52.23, "lon": 21.01, "min_plan": "builder", "aws_region": "eu-central-1"},
    {"code": "fi", "name": "Finland", "city": "Helsinki", "lat": 60.17, "lon": 24.94, "min_plan": "builder", "aws_region": "eu-north-1"},
    {"code": "no", "name": "Norway", "city": "Oslo", "lat": 59.91, "lon": 10.75, "min_plan": "builder", "aws_region": "eu-north-1"},
    {"code": "dk", "name": "Denmark", "city": "Copenhagen", "lat": 55.68, "lon": 12.57, "min_plan": "builder", "aws_region": "eu-north-1"},
    # Americas
    {"code": "us", "name": "United States", "city": "Virginia", "lat": 38.9, "lon": -77.4, "min_plan": "free", "aws_region": "us-east-1"},
    {"code": "ca", "name": "Canada", "city": "Toronto", "lat": 43.65, "lon": -79.38, "min_plan": "builder", "aws_region": "ca-central-1"},
    {"code": "br", "name": "Brazil", "city": "Sao Paulo", "lat": -23.55, "lon": -46.63, "min_plan": "builder", "aws_region": "sa-east-1"},
    # Asia and the Gulf
    {"code": "in", "name": "India", "city": "Mumbai", "lat": 19.08, "lon": 72.88, "min_plan": "free", "aws_region": "ap-south-1"},
    {"code": "sg", "name": "Singapore", "city": "Singapore", "lat": 1.35, "lon": 103.82, "min_plan": "builder", "aws_region": "ap-southeast-1"},
    {"code": "jp", "name": "Japan", "city": "Tokyo", "lat": 35.68, "lon": 139.69, "min_plan": "builder", "aws_region": "ap-northeast-1"},
    {"code": "ae", "name": "UAE", "city": "Dubai", "lat": 25.2, "lon": 55.27, "min_plan": "startup", "aws_region": "me-central-1"},
    {"code": "kr", "name": "South Korea", "city": "Seoul", "lat": 37.57, "lon": 126.98, "min_plan": "startup", "aws_region": "ap-northeast-2"},
    {"code": "au", "name": "Australia", "city": "Sydney", "lat": -33.87, "lon": 151.21, "min_plan": "startup", "aws_region": "ap-southeast-2"},
    {"code": "id", "name": "Indonesia", "city": "Jakarta", "lat": -6.21, "lon": 106.85, "min_plan": "startup", "aws_region": "ap-southeast-3"},
    {"code": "my", "name": "Malaysia", "city": "Kuala Lumpur", "lat": 3.14, "lon": 101.69, "min_plan": "startup", "aws_region": "ap-southeast-5"},
    {"code": "th", "name": "Thailand", "city": "Bangkok", "lat": 13.76, "lon": 100.5, "min_plan": "startup", "aws_region": "ap-southeast-7"},
    {"code": "hk", "name": "Hong Kong", "city": "Hong Kong", "lat": 22.32, "lon": 114.17, "min_plan": "startup", "aws_region": "ap-east-1"},
    {"code": "nz", "name": "New Zealand", "city": "Auckland", "lat": -36.85, "lon": 174.76, "min_plan": "startup", "aws_region": "ap-southeast-6"},
]
DEVICES = {"free": 1, "builder": 5, "startup": 20, "scale": 50}
COUNTRIES_BY_PLAN = {"free": 8, "builder": 19, "startup": 27, "scale": len(COUNTRIES)}
RANK = {"free": 0, "builder": 1, "startup": 2, "scale": 3}

def init():
    for sql in (
        "CREATE TABLE IF NOT EXISTS vpn_nodes(id TEXT PRIMARY KEY, country TEXT, host TEXT, port INTEGER, pubkey TEXT, status TEXT, capacity INTEGER, created_at INTEGER)",
        "CREATE TABLE IF NOT EXISTS vpn_peers(id TEXT PRIMARY KEY, account_id TEXT, country TEXT, device TEXT, priv_enc TEXT, pubkey TEXT, psk TEXT, address TEXT, created_at INTEGER, expires_at INTEGER, revoked INTEGER DEFAULT 0, bytes INTEGER DEFAULT 0, node_id TEXT)",
    ):
        try: db.run(sql)
        except Exception: pass
    try: db.run("ALTER TABLE vpn_peers ADD COLUMN node_id TEXT")
    except Exception: pass
init()

def _fernet():
    from cryptography.fernet import Fernet
    key = base64.urlsafe_b64encode(hashlib.sha256((config.ADMIN_SECRET or "stew-dev").encode()).digest())
    return Fernet(key)

def _enc(s): return _fernet().encrypt(s.encode()).decode()
def _dec(s): return _fernet().decrypt(s.encode()).decode()

def keypair():
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import serialization as ser
    k = X25519PrivateKey.generate()
    priv = base64.b64encode(k.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())).decode()
    pub = base64.b64encode(k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)).decode()
    return priv, pub

def psk():
    return base64.b64encode(secrets.token_bytes(32)).decode()

def _node(country):
    return vpn_nodes.live_node(country)


def _node_by_id(node_id):
    """The exact node a peer was issued on, so scaling a country stays correct."""
    if not node_id:
        return None
    return vpn_nodes.live_node_by_id(node_id)

def regions(plan="free"):
    out = []
    for c in COUNTRIES:
        n = _node(c["code"])
        allowed = RANK.get(plan, 0) >= RANK.get(c["min_plan"], 0)
        out.append({**c, "live": bool(n), "endpoint": (n["host"] + ":" + str(n["port"])) if n else None,
                    "public_key": n["pubkey"] if n else None, "allowed": allowed,
                    "status": "live" if n else "planned"})
    return out

def register_node(country, host, port, pubkey, capacity=200, agent_port=9100):
    if not any(c["code"] == country for c in COUNTRIES): raise ValueError("Unknown country")
    return vpn_nodes.register(country, host, port, pubkey, capacity, agent_port)

def create_peer(aid, plan, country, device="device", ttl_days=30):
    meta = next((c for c in COUNTRIES if c["code"] == country), None)
    if not meta: raise ValueError("Unknown country")
    if RANK.get(plan, 0) < RANK.get(meta["min_plan"], 0):
        raise PermissionError(f"{meta['name']} needs the {meta['min_plan']} plan")
    live = _node(country)
    if not live:
        raise LookupError(f"No Stew VPN node is live in {meta['name']} yet. Nothing was created, so you were not charged.")
    n = db.one("SELECT COUNT(*) n FROM vpn_peers WHERE account_id=? AND revoked=0", [aid])["n"]
    if n >= DEVICES.get(plan, 1):
        raise PermissionError(f"Your {plan} plan allows {DEVICES.get(plan,1)} device(s). Upgrade or revoke one.")
    priv, pub = keypair()
    pskval = psk()
    used = db.rows("SELECT address FROM vpn_peers WHERE country=?", [country])
    taken = {r["address"] for r in used}
    host = 2
    while f"10.66.{COUNTRIES.index(meta)}.{host}/32" in taken and host < 250: host += 1
    addr = f"10.66.{COUNTRIES.index(meta)}.{host}/32"
    pid = "peer_" + secrets.token_hex(6); now = int(time.time())
    # Put the peer on the tunnel first. A config is only handed out once the node
    # that terminates it actually knows the peer, so the file always connects.
    try:
        vpn_agent.add_peer(live, pub, pskval, addr)
    except vpn_agent.NodeError as e:
        raise LookupError(f"The node in {meta['name']} did not accept the peer ({e}). "
                          f"Nothing was created, so you were not charged.")
    db.run("INSERT INTO vpn_peers(id,account_id,country,device,priv_enc,pubkey,psk,address,created_at,expires_at,revoked,node_id) VALUES(?,?,?,?,?,?,?,?,?,?,0,?)",
           [pid, aid, country, device, _enc(priv), pub, pskval, addr, now, now + ttl_days * 86400, live["id"]])
    return {"id": pid, "country": country, "device": device, "address": addr,
            "endpoint": f"{live['host']}:{live['port']}", "expires_at": now + ttl_days * 86400}

def peers(aid):
    return db.rows("SELECT id,country,device,address,created_at,expires_at,revoked FROM vpn_peers WHERE account_id=? ORDER BY created_at DESC", [aid])

def revoke(aid, pid):
    p = db.one("SELECT * FROM vpn_peers WHERE id=? AND account_id=?", [pid, aid])
    if not p:
        raise LookupError("No such peer")
    removed = False
    node = _node_by_id(p.get("node_id")) or _node(p["country"])
    if node and p.get("pubkey"):
        try:
            vpn_agent.remove_peer(node, p["pubkey"])
            removed = True
        except vpn_agent.NodeError:
            removed = False
    db.run("UPDATE vpn_peers SET revoked=1 WHERE id=? AND account_id=?", [pid, aid])
    return {"revoked": pid, "removed_from_node": removed}

def config_text(aid, pid):
    p = db.one("SELECT * FROM vpn_peers WHERE id=? AND account_id=? AND revoked=0", [pid, aid])
    if not p: raise LookupError("No such peer")
    node = _node_by_id(p.get("node_id")) or _node(p["country"])
    if not node: raise LookupError("That node is offline right now")
    meta = next(c for c in COUNTRIES if c["code"] == p["country"])
    # DNS goes to the node only when its resolver actually answers on 10.66.0.1.
    # A DNS line pointing at a dead resolver breaks every lookup on the device, and
    # wg-quick refuses to start at all on hosts without resolvconf, so the line is
    # served only when the node reported the resolver is live. Without it the client
    # keeps its own resolver, and AllowedIPs 0.0.0.0/0 still carries it through the tunnel.
    dns = "DNS = 10.66.0.1\n" if node.get("dns") else ""
    return (f"[Interface]\nPrivateKey = {_dec(p['priv_enc'])}\nAddress = {p['address']}\n{dns}\n"
            f"[Peer]\nPublicKey = {node['pubkey']}\nPresharedKey = {p['psk']}\n"
            f"Endpoint = {node['host']}:{node['port']}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n"
            f"# Stew VPN · {meta['city']}, {meta['name']}\n")

def qr_svg(text):
    try:
        import qrcode, qrcode.image.svg, io
    except Exception as e:
        raise RuntimeError("QR rendering is not installed on this node") from e
    img = qrcode.make(text, image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO(); img.save(buf)
    return buf.getvalue().decode()


HOW_TO = """How to use Stew VPN

1. Create a device: POST /api/v1/vpn/peers with {"country":"ng","device":"phone"}. The console does this on the VPN page.
2. Fetch its config: GET /api/v1/vpn/peers/{id}/config returns a wg-quick file.
3. Scan the QR: GET /api/v1/vpn/peers/{id}/qr, or paste the text into the WireGuard app.
4. Turn the tunnel on in the WireGuard client. Your traffic leaves from that country.
5. Revoke any time: DELETE /api/v1/vpn/peers/{id}.

Peers are only issued for a country with a live node, so a config always works.
"""

def usage(aid, plan):
    rows = db.rows("SELECT country, COUNT(*) n FROM vpn_peers WHERE account_id=? AND revoked=0 GROUP BY country", [aid])
    live = db.rows("SELECT country FROM vpn_nodes WHERE status='live'")
    return {"devices_used": sum(r["n"] for r in rows), "devices_allowed": DEVICES.get(plan, 1),
            "by_country": {r["country"]: r["n"] for r in rows},
            "countries_live": [r["country"] for r in live],
            "countries_total": len(COUNTRIES),
            "countries_allowed": COUNTRIES_BY_PLAN.get(plan, 4),
            "plan": plan, "how_to": HOW_TO}
