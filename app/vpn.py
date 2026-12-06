"""Stew VPN: WireGuard peers, per-country routing, plan limits.

Peers are only issued for a country that has a live node, because a config that
points at nothing is a lie. Register nodes with POST /v1/vpn/nodes (owner only).
"""
import base64, hashlib, json, secrets, time
from . import config, db, plans

COUNTRIES = [
    {"code": "ng", "name": "Nigeria", "city": "Lagos", "lat": 6.52, "lon": 3.37, "min_plan": "free"},
    {"code": "za", "name": "South Africa", "city": "Johannesburg", "lat": -26.2, "lon": 28.04, "min_plan": "free"},
    {"code": "ke", "name": "Kenya", "city": "Nairobi", "lat": -1.29, "lon": 36.82, "min_plan": "free"},
    {"code": "de", "name": "Germany", "city": "Frankfurt", "lat": 50.11, "lon": 8.68, "min_plan": "builder"},
    {"code": "gb", "name": "United Kingdom", "city": "London", "lat": 51.5, "lon": -0.12, "min_plan": "builder"},
    {"code": "us", "name": "United States", "city": "Virginia", "lat": 38.9, "lon": -77.4, "min_plan": "builder"},
    {"code": "ae", "name": "UAE", "city": "Dubai", "lat": 25.2, "lon": 55.27, "min_plan": "startup"},
    {"code": "sg", "name": "Singapore", "city": "Singapore", "lat": 1.35, "lon": 103.82, "min_plan": "startup"},
]
DEVICES = {"free": 1, "builder": 5, "startup": 20, "scale": 50}
COUNTRIES_BY_PLAN = {"free": 3, "builder": 6, "startup": 8, "scale": 8}
RANK = {"free": 0, "builder": 1, "startup": 2, "scale": 3}

def init():
    for sql in (
        "CREATE TABLE IF NOT EXISTS vpn_nodes(id TEXT PRIMARY KEY, country TEXT, host TEXT, port INTEGER, pubkey TEXT, status TEXT, capacity INTEGER, created_at INTEGER)",
        "CREATE TABLE IF NOT EXISTS vpn_peers(id TEXT PRIMARY KEY, account_id TEXT, country TEXT, device TEXT, priv_enc TEXT, pubkey TEXT, psk TEXT, address TEXT, created_at INTEGER, expires_at INTEGER, revoked INTEGER DEFAULT 0, bytes INTEGER DEFAULT 0)",
    ):
        try: db.run(sql)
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
    return db.one("SELECT * FROM vpn_nodes WHERE country=? AND status='live' ORDER BY created_at DESC", [country])

def regions(plan="free"):
    out = []
    for c in COUNTRIES:
        n = _node(c["code"])
        allowed = RANK.get(plan, 0) >= RANK.get(c["min_plan"], 0)
        out.append({**c, "live": bool(n), "endpoint": (n["host"] + ":" + str(n["port"])) if n else None,
                    "public_key": n["pubkey"] if n else None, "allowed": allowed,
                    "status": "live" if n else "planned"})
    return out

def register_node(country, host, port, pubkey, capacity=200):
    if not any(c["code"] == country for c in COUNTRIES): raise ValueError("Unknown country")
    nid = "node_" + secrets.token_hex(5)
    db.run("INSERT INTO vpn_nodes(id,country,host,port,pubkey,status,capacity,created_at) VALUES(?,?,?,?,?,?,?,?)",
           [nid, country, host, int(port), pubkey, "live", int(capacity), int(time.time())])
    return {"id": nid, "country": country, "endpoint": f"{host}:{port}"}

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
    used = db.rows("SELECT address FROM vpn_peers WHERE country=?", [country])
    taken = {r["address"] for r in used}
    host = 2
    while f"10.66.{COUNTRIES.index(meta)}.{host}/32" in taken and host < 250: host += 1
    addr = f"10.66.{COUNTRIES.index(meta)}.{host}/32"
    pid = "peer_" + secrets.token_hex(6); now = int(time.time())
    db.run("INSERT INTO vpn_peers(id,account_id,country,device,priv_enc,pubkey,psk,address,created_at,expires_at,revoked) VALUES(?,?,?,?,?,?,?,?,?,?,0)",
           [pid, aid, country, device, _enc(priv), pub, psk(), addr, now, now + ttl_days * 86400])
    return {"id": pid, "country": country, "device": device, "address": addr, "expires_at": now + ttl_days * 86400}

def peers(aid):
    return db.rows("SELECT id,country,device,address,created_at,expires_at,revoked FROM vpn_peers WHERE account_id=? ORDER BY created_at DESC", [aid])

def revoke(aid, pid):
    db.run("UPDATE vpn_peers SET revoked=1 WHERE id=? AND account_id=?", [pid, aid])
    return {"revoked": pid}

def config_text(aid, pid):
    p = db.one("SELECT * FROM vpn_peers WHERE id=? AND account_id=? AND revoked=0", [pid, aid])
    if not p: raise LookupError("No such peer")
    node = _node(p["country"])
    if not node: raise LookupError("That node is offline right now")
    meta = next(c for c in COUNTRIES if c["code"] == p["country"])
    return (f"[Interface]\nPrivateKey = {_dec(p['priv_enc'])}\nAddress = {p['address']}\nDNS = 10.66.0.1\n\n"
            f"[Peer]\nPublicKey = {node['pubkey']}\nPresharedKey = {p['psk']}\n"
            f"Endpoint = {node['host']}:{node['port']}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
            f"# Stew VPN · {meta['city']}, {meta['name']}\n")

def qr_svg(text):
    try:
        import qrcode, qrcode.image.svg, io
    except Exception as e:
        raise RuntimeError("QR rendering is not installed on this node") from e
    img = qrcode.make(text, image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO(); img.save(buf)
    return buf.getvalue().decode()
