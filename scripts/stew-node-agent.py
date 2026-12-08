#!/usr/bin/env python3
"""Stew VPN node agent.

Runs beside WireGuard on the node. Serves a health probe the control plane uses
to decide whether a node is live, and an authenticated peer API so the control
plane can actually put peers on the tunnel. Without this, a peer config points
at a server that has never heard of the peer.

Endpoints (all except /health need X-Node-Token):
  GET    /health          -> {wg, peers, uptime_s, version, iface}
  GET    /peers           -> [{pubkey, address, handshake, rx, tx}]
  POST   /peers           -> {"pubkey","psk","address"} adds a peer
  DELETE /peers/<pubkey>  -> removes a peer

Peers are applied with `wg set` and then written back to the interface config so
they survive a reboot. The [Interface] section and its PostUp rules are kept.
"""
import json
import os
import subprocess
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

IFACE = os.environ.get("STEW_WG_IFACE", "wg0")
CONF = f"/etc/wireguard/{IFACE}.conf"
TOKEN_FILE = os.environ.get("STEW_NODE_TOKEN_FILE", "/etc/stew-node/token")
PORT = int(os.environ.get("STEW_AGENT_PORT", "9100"))
STARTED = int(time.time())
VERSION = "stew-node/1.3"


def _token() -> str:
    try:
        with open(TOKEN_FILE) as f:
            return f.read().strip()
    except Exception:
        return ""


def _run(args: list, timeout: int = 10):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        return subprocess.CompletedProcess(args, 1, "", str(e))


def peers() -> list:
    """Live peers from `wg show <iface> dump`."""
    out = _run(["wg", "show", IFACE, "dump"])
    if out.returncode != 0:
        return []
    rows = []
    for line in out.stdout.strip().splitlines()[1:]:
        f = line.split("\t")
        if len(f) < 8:
            continue
        rows.append({
            "pubkey": f[0],
            "psk": f[1] if f[1] != "(none)" else "",
            "endpoint": f[2] if f[2] != "(none)" else "",
            "address": f[3],
            "handshake": int(f[4] or 0),
            "rx": int(f[5] or 0),
            "tx": int(f[6] or 0),
        })
    return rows


def pubkey() -> str:
    try:
        with open("/etc/wireguard/server.pub") as f:
            return f.read().strip()
    except Exception:
        out = _run(["wg", "show", IFACE, "public-key"])
        return out.stdout.strip() if out.returncode == 0 else ""


def listen_port() -> int:
    try:
        with open(CONF) as f:
            for line in f:
                if line.strip().lower().startswith("listenport"):
                    return int(line.split("=")[1].strip())
    except Exception:
        pass
    return 51820


def diag() -> dict:
    """What a human would check first when a tunnel handshakes but carries nothing."""
    def sh(cmd):
        out = _run(["bash", "-c", cmd], timeout=8)
        return (out.stdout + out.stderr).strip()[:600]
    return {
        "ip_forward": sh("cat /proc/sys/net/ipv4/ip_forward"),
        "default_route": sh("ip -4 route show default"),
        "wg_addr": sh("ip -4 addr show %s | grep inet" % IFACE),
        "nat_rules": sh("iptables -t nat -S POSTROUTING"),
        "forward_rules": sh("iptables -S FORWARD"),
        "forward_policy": sh("iptables -S FORWARD | head -1"),
        "wg": sh("wg show %s | head -20" % IFACE),
    }


def wg_up() -> bool:
    out = _run(["wg", "show", IFACE])
    return out.returncode == 0 and "interface:" in out.stdout


def _base_conf() -> str:
    """Everything before the first [Peer] block, i.e. the [Interface] section."""
    try:
        with open(CONF) as f:
            text = f.read()
    except Exception:
        return ""
    marker = text.find("[Peer]")
    return (text if marker == -1 else text[:marker]).rstrip() + "\n"


def _save() -> None:
    """Rewrite the peer blocks from live state, keeping the interface section."""
    base = _base_conf()
    if not base:
        return
    parts = [base]
    for p in peers():
        parts.append("\n[Peer]\nPublicKey = %s\n" % p["pubkey"])
        if p.get("psk"):
            parts.append("PresharedKey = %s\n" % p["psk"])
        if p.get("address"):
            parts.append("AllowedIPs = %s\n" % p["address"])
    try:
        tmp = CONF + ".tmp"
        with open(tmp, "w") as f:
            f.write("".join(parts))
        os.chmod(tmp, 0o600)
        os.replace(tmp, CONF)
    except Exception:
        pass


def add_peer(pubkey: str, psk: str, address: str) -> dict:
    if not pubkey or not address:
        raise ValueError("pubkey and address are required")
    if "/" not in address:
        address = address + "/32"
    psk_file = "/tmp/.stew-psk"
    try:
        if psk:
            with open(psk_file, "w") as f:
                f.write(psk)
            os.chmod(psk_file, 0o600)
        cmd = ["wg", "set", IFACE, "peer", pubkey, "allowed-ips", address]
        if psk:
            cmd += ["preshared-key", psk_file]
        out = _run(cmd)
        if out.returncode != 0:
            raise RuntimeError(out.stderr.strip()[:200] or "wg set failed")
    finally:
        try:
            os.remove(psk_file)
        except Exception:
            pass
    _save()
    return {"ok": True, "pubkey": pubkey, "address": address}


def del_peer(pubkey: str) -> dict:
    out = _run(["wg", "set", IFACE, "peer", pubkey, "remove"])
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip()[:200] or "wg set remove failed")
    _save()
    return {"ok": True, "removed": pubkey}


class Handler(BaseHTTPRequestHandler):
    server_version = VERSION

    def _send(self, code: int, body: dict) -> None:
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _authed(self) -> bool:
        want = _token()
        got = self.headers.get("x-node-token", "")
        if not want:
            self._send(503, {"error": "node token is not configured on this node"})
            return False
        if got != want:
            self._send(401, {"error": "bad node token"})
            return False
        return True

    def _body(self) -> dict:
        n = int(self.headers.get("content-length") or 0)
        if not n:
            return {}
        return json.loads(self.rfile.read(n).decode() or "{}")

    def do_GET(self):  # noqa: N802
        path = self.path.split("?")[0]
        if path == "/health":
            self._send(200, {"wg": wg_up(), "peers": len(peers()), "uptime_s": int(time.time()) - STARTED,
                             "version": VERSION, "iface": IFACE})
            return
        if path == "/diag":
            if not self._authed():
                return
            self._send(200, diag())
            return
        if path == "/info":
            # lets the control plane register a node from its address alone
            self._send(200, {"pubkey": pubkey(), "port": listen_port(), "iface": IFACE,
                             "dns": os.path.exists("/etc/stew-node/dns"),
                             "version": VERSION, "uptime_s": int(time.time()) - STARTED})
            return
        if path == "/peers":
            if not self._authed():
                return
            self._send(200, {"peers": peers()})
            return
        self._send(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        if self.path.split("?")[0] != "/peers":
            self._send(404, {"error": "not found"})
            return
        if not self._authed():
            return
        try:
            b = self._body()
            self._send(200, add_peer(b.get("pubkey", ""), b.get("psk", ""), b.get("address", "")))
        except Exception as e:  # noqa: BLE001
            self._send(400, {"error": str(e)[:200]})

    def do_DELETE(self):  # noqa: N802
        path = self.path.split("?")[0]
        if not path.startswith("/peers/"):
            self._send(404, {"error": "not found"})
            return
        if not self._authed():
            return
        try:
            self._send(200, del_peer(unquote(path[len("/peers/"):])))
        except Exception as e:  # noqa: BLE001
            self._send(400, {"error": str(e)[:200]})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
