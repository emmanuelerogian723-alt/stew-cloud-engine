#!/usr/bin/env bash
# Stew VPN node installer.
#
# Run this on a fresh Ubuntu/Debian VPS as root. It installs WireGuard, builds
# the tunnel, and starts the Stew node agent on :9100 so the control plane can
# verify the node is really up before issuing any peer config.
#
#   curl -fsSL https://raw.githubusercontent.com/emmanuelerogian723-alt/stew-cloud-engine/main/scripts/stew-node.sh | sudo bash -s -- --port 51820
#
# At the end it prints the node public key. Register that with:
#   POST /v1/vpn/nodes {"country":"ng","host":"<ip>","port":51820,"public_key":"<key>"}
set -euo pipefail

WG_PORT=51820
WG_IF=wg0
WG_NET=10.66.0.1/24
AGENT_PORT=9100
PUBLIC_IP=""

while [ $# -gt 0 ]; do
  case "$1" in
    --port) WG_PORT="$2"; shift 2 ;;
    --agent-port) AGENT_PORT="$2"; shift 2 ;;
    --public-ip) PUBLIC_IP="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ "$(id -u)" != "0" ]; then echo "run as root" >&2; exit 1; fi

echo "==> installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq wireguard wireguard-tools iptables curl python3 >/dev/null

echo "==> building keys"
mkdir -p /etc/wireguard && chmod 700 /etc/wireguard
if [ ! -f /etc/wireguard/server.key ]; then
  umask 077
  wg genkey > /etc/wireguard/server.key
  wg pubkey < /etc/wireguard/server.key > /etc/wireguard/server.pub
fi
SERVER_PRIV=$(cat /etc/wireguard/server.key)
SERVER_PUB=$(cat /etc/wireguard/server.pub)

echo "==> writing $WG_IF"
IFACE=$(ip -4 route ls default | grep -Po '(?<=dev )(\S+)' | head -1)
cat > /etc/wireguard/$WG_IF.conf <<CONF
[Interface]
Address = $WG_NET
ListenPort = $WG_PORT
PrivateKey = $SERVER_PRIV
SaveConfig = false
PostUp   = iptables -A FORWARD -i $WG_IF -j ACCEPT; iptables -A FORWARD -o $WG_IF -j ACCEPT; iptables -t nat -A POSTROUTING -s ${WG_NET%.*}.0/24 -o $IFACE -j MASQUERADE
PostDown = iptables -D FORWARD -i $WG_IF -j ACCEPT; iptables -D FORWARD -o $WG_IF -j ACCEPT; iptables -t nat -D POSTROUTING -s ${WG_NET%.*}.0/24 -o $IFACE -j MASQUERADE
CONF
chmod 600 /etc/wireguard/$WG_IF.conf

echo "==> enabling forwarding"
sysctl -qw net.ipv4.ip_forward=1
grep -q '^net.ipv4.ip_forward=1' /etc/sysctl.conf || echo 'net.ipv4.ip_forward=1' >> /etc/sysctl.conf

systemctl enable --now "wg-quick@$WG_IF" >/dev/null 2>&1 || systemctl restart "wg-quick@$WG_IF"

echo "==> installing the node agent on :$AGENT_PORT"
cat > /usr/local/bin/stew-node-agent <<'PY'
#!/usr/bin/env python3
"""Reports real tunnel state so the control plane can verify this node."""
import json, subprocess, time
from http.server import BaseHTTPRequestHandler, HTTPServer

STARTED = int(time.time())

def wg_state():
    try:
        out = subprocess.run(["wg", "show", "wg0"], capture_output=True, text=True, timeout=5)
        if out.returncode != 0:
            return False, 0
        peers = sum(1 for line in out.stdout.splitlines() if line.startswith("peer:"))
        return ("interface: wg0" in out.stdout), peers
    except Exception:
        return False, 0

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.split("?")[0] != "/health":
            self.send_response(404); self.end_headers(); return
        up, peers = wg_state()
        body = json.dumps({"wg": up, "peers": peers, "uptime_s": int(time.time()) - STARTED,
                           "version": "stew-node/1.0"}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass

if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 9100), H).serve_forever()
PY
chmod +x /usr/local/bin/stew-node-agent

cat > /etc/systemd/system/stew-node-agent.service <<'UNIT'
[Unit]
Description=Stew VPN node health agent
After=network.target wg-quick@wg0.service

[Service]
ExecStart=/usr/local/bin/stew-node-agent
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now stew-node-agent >/dev/null 2>&1 || systemctl restart stew-node-agent

if [ -z "$PUBLIC_IP" ]; then
  PUBLIC_IP=$(curl -fsS -m 8 https://api.ipify.org || true)
fi

echo
echo "================ Stew VPN node ready ================"
echo "endpoint      : ${PUBLIC_IP}:${WG_PORT}"
echo "public key    : ${SERVER_PUB}"
echo "agent health  : http://${PUBLIC_IP}:${AGENT_PORT}/health"
echo
echo "register it:"
echo "  curl -X POST https://stew-cloud.vercel.app/api/v1/vpn/nodes \\"
echo "    -H 'Authorization: Bearer <owner console token>' \\"
echo "    -H 'content-type: application/json' \\"
echo "    -d '{\"country\":\"ng\",\"host\":\"${PUBLIC_IP}\",\"port\":${WG_PORT},\"public_key\":\"${SERVER_PUB}\"}'"
echo
echo "Open UDP ${WG_PORT} and TCP ${AGENT_PORT} in this VPS firewall, or the"
echo "control plane will (correctly) keep the node out of rotation."
echo "====================================================="
