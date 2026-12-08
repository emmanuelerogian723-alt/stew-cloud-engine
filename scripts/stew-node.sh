#!/usr/bin/env bash
# Stew VPN node installer.
#
# Run this on a fresh Ubuntu/Debian host as root. It installs WireGuard, builds
# the tunnel, and starts the Stew node agent on :9100 so the control plane can
# (a) verify the node is really up and (b) put peers on the tunnel.
#
#   curl -fsSL https://raw.githubusercontent.com/emmanuelerogian723-alt/stew-cloud-engine/main/scripts/stew-node.sh | sudo bash -s -- --token <node-token>
#
# At the end it prints the node public key. Register that with:
#   POST /v1/vpn/nodes {"country":"se","host":"<ip>","port":51820,"public_key":"<key>"}
set -euo pipefail

WG_PORT=51820
WG_IF=wg0
# Peers are issued 10.66.<country-index>.<host>/32, so the node must own and
# NAT the whole /16. A /24 here masquerades only 10.66.0.x and silently drops
# every peer in another country index: the tunnel handshakes but carries nothing.
WG_NET=10.66.0.1/16
WG_SRC=10.66.0.0/16
AGENT_PORT=9100
PUBLIC_IP=""
NODE_TOKEN="${STEW_NODE_TOKEN:-}"
REPO_RAW="https://raw.githubusercontent.com/emmanuelerogian723-alt/stew-cloud-engine/main/scripts"

while [ $# -gt 0 ]; do
  case "$1" in
    --port) WG_PORT="$2"; shift 2 ;;
    --agent-port) AGENT_PORT="$2"; shift 2 ;;
    --public-ip) PUBLIC_IP="$2"; shift 2 ;;
    --token) NODE_TOKEN="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

if [ "$(id -u)" != "0" ]; then echo "run as root" >&2; exit 1; fi

echo "==> installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq wireguard wireguard-tools iptables curl python3 unbound dnsutils \
  unattended-upgrades ca-certificates >/dev/null
# MSS clamp below keeps large HTTPS packets from stalling inside the tunnel MTU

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
PostUp   = iptables -A FORWARD -i $WG_IF -o $WG_IF -j DROP; iptables -A FORWARD -i $WG_IF -j ACCEPT; iptables -A FORWARD -o $WG_IF -j ACCEPT; iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu; iptables -t nat -A POSTROUTING -s $WG_SRC -o $IFACE -j MASQUERADE
PostDown = iptables -D FORWARD -i $WG_IF -o $WG_IF -j DROP; iptables -D FORWARD -i $WG_IF -j ACCEPT; iptables -D FORWARD -o $WG_IF -j ACCEPT; iptables -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu; iptables -t nat -D POSTROUTING -s $WG_SRC -o $IFACE -j MASQUERADE
CONF
chmod 600 /etc/wireguard/$WG_IF.conf

echo "==> enabling forwarding"
sysctl -qw net.ipv4.ip_forward=1
grep -q '^net.ipv4.ip_forward=1' /etc/sysctl.conf || echo 'net.ipv4.ip_forward=1' >> /etc/sysctl.conf

echo "==> hardening the kernel"
cat > /etc/sysctl.d/99-stew-node.conf <<'SYS'
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.log_martians = 1
SYS
sysctl -q --system

systemctl enable --now "wg-quick@$WG_IF" >/dev/null 2>&1 || systemctl restart "wg-quick@$WG_IF"

echo "==> node token"
mkdir -p /etc/stew-node && chmod 700 /etc/stew-node
if [ -z "$NODE_TOKEN" ]; then
  if [ -f /etc/stew-node/token ]; then
    NODE_TOKEN=$(cat /etc/stew-node/token)
  else
    NODE_TOKEN=$(head -c 32 /dev/urandom | base64 | tr -d '\n=+/' | cut -c1-43)
  fi
fi
umask 077; printf '%s' "$NODE_TOKEN" > /etc/stew-node/token; chmod 600 /etc/stew-node/token

echo "==> resolver for peers (unbound on the tunnel address)"
mkdir -p /etc/systemd/system/unbound.service.d
printf '[Unit]\nAfter=wg-quick@%s.service\nWants=wg-quick@%s.service\n' "$WG_IF" "$WG_IF" \
  > /etc/systemd/system/unbound.service.d/after-wg.conf
cat > /etc/unbound/unbound.conf.d/stew.conf <<'UNB'
server:
    interface: 10.66.0.1
    interface: 127.0.0.1
    port: 53
    do-daemonize: no
    access-control: 10.66.0.0/16 allow
    access-control: 127.0.0.0/8 allow
    access-control: 0.0.0.0/0 refuse
    hide-identity: yes
    hide-version: yes
    qname-minimisation: yes
    prefetch: yes
    cache-min-ttl: 60
    cache-max-ttl: 3600
    # never answer for private space: that is how a DNS rebind attacks a peer
    private-address: 10.0.0.0/8
    private-address: 172.16.0.0/12
    private-address: 192.168.0.0/16
    private-address: 169.254.0.0/16
forward-zone:
    name: "."
    forward-addr: 1.1.1.1
    forward-addr: 9.9.9.9
UNB
systemctl daemon-reload
systemctl enable unbound >/dev/null 2>&1 || true
systemctl restart unbound || true
sleep 2
if [ -n "$(dig +short +time=3 +tries=1 @10.66.0.1 example.com 2>/dev/null)" ]; then
  printf '1' > /etc/stew-node/dns
  echo "    resolver answers on 10.66.0.1"
else
  rm -f /etc/stew-node/dns
  echo "    resolver did not answer; peers will keep their own DNS"
fi

echo "==> locking down ssh"
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/99-stew-node.conf <<'SSHD'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
MaxAuthTries 3
X11Forwarding no
AllowAgentForwarding no
PermitEmptyPasswords no
SSHD
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true

echo "==> unattended security updates"
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' \
  > /etc/apt/apt.conf.d/20auto-upgrades
systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true

echo "==> installing the node agent on :$AGENT_PORT"
curl -fsSL "$REPO_RAW/stew-node-agent.py" -o /usr/local/bin/stew-node-agent
chmod +x /usr/local/bin/stew-node-agent

cat > /usr/local/bin/stew-agent-firewall <<FW
#!/bin/bash
# Health probes are cheap and the agent needs them, but a public port should not
# be free to hammer. Idempotent, so it is safe on every service start.
iptables -C INPUT -p tcp --dport $AGENT_PORT -m conntrack --ctstate NEW \
  -m limit --limit 120/minute --limit-burst 60 -j ACCEPT 2>/dev/null \
  || iptables -A INPUT -p tcp --dport $AGENT_PORT -m conntrack --ctstate NEW \
       -m limit --limit 120/minute --limit-burst 60 -j ACCEPT
iptables -C INPUT -p tcp --dport $AGENT_PORT -j DROP 2>/dev/null \
  || iptables -A INPUT -p tcp --dport $AGENT_PORT -j DROP
FW
chmod +x /usr/local/bin/stew-agent-firewall

cat > /etc/systemd/system/stew-node-agent.service <<UNIT
[Unit]
Description=Stew VPN node agent
After=network.target wg-quick@$WG_IF.service
[Service]
Environment=STEW_WG_IFACE=$WG_IF
Environment=STEW_AGENT_PORT=$AGENT_PORT
Environment=STEW_NODE_TOKEN_FILE=/etc/stew-node/token
ExecStartPre=/usr/local/bin/stew-agent-firewall
ExecStart=/usr/bin/python3 /usr/local/bin/stew-node-agent
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now stew-node-agent >/dev/null 2>&1 || systemctl restart stew-node-agent

sleep 2
echo "==> local health"
curl -fsS "http://127.0.0.1:$AGENT_PORT/health" || echo "(agent not answering yet)"

if [ -z "$PUBLIC_IP" ]; then
  PUBLIC_IP=$(curl -fsS -m 8 https://api.ipify.org || true)
fi

echo
echo "================ Stew VPN node ready ================"
echo "endpoint      : ${PUBLIC_IP}:${WG_PORT}"
echo "public key    : ${SERVER_PUB}"
echo "agent health  : http://${PUBLIC_IP}:${AGENT_PORT}/health"
echo
echo "Open UDP ${WG_PORT} and TCP ${AGENT_PORT} in this host's firewall, or the"
echo "control plane will (correctly) keep the node out of rotation."
echo "====================================================="
