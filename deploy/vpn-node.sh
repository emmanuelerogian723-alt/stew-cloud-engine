#!/usr/bin/env bash
# Bring one Stew VPN node up on a fresh Ubuntu 22.04 host, then register it.
# Usage: STEW_TOKEN=stew_sess_... COUNTRY=ng PUBLIC_HOST=1.2.3.4 ./vpn-node.sh
set -euo pipefail
COUNTRY="${COUNTRY:-ng}"; PORT="${PORT:-51820}"; NIC="${NIC:-$(ip route | awk '/default/ {print $5; exit}')}"
PUBLIC_HOST="${PUBLIC_HOST:?set PUBLIC_HOST to the node public IP or DNS}"
apt-get update -qq && apt-get install -y -qq wireguard qrencode curl >/dev/null
cd /etc/wireguard
umask 077
[ -f privatekey ] || wg genkey > privatekey
[ -f preshared ]  || wg genpsk > preshared
PUB="$(cat privatekey | wg pubkey)"
cat > wg0.conf <<CONF
[Interface]
Address = 10.66.0.1/24
ListenPort = $PORT
PrivateKey = $(cat privatekey)
PostUp   = iptables -t nat -A POSTROUTING -o $NIC -j MASQUERADE; iptables -A FORWARD -i wg0 -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -o $NIC -j MASQUERADE; iptables -D FORWARD -i wg0 -j ACCEPT
CONF
sysctl -qw net.ipv4.ip_forward=1
systemctl enable --now wg-quick@wg0
echo "node public key: $PUB"
if [ -n "${STEW_TOKEN:-}" ]; then
  curl -sS -X POST https://stew-cloud.vercel.app/api/v1/vpn/nodes \
    -H "authorization: Bearer $STEW_TOKEN" -H "content-type: application/json" \
    -d "{\"country\":\"$COUNTRY\",\"host\":\"$PUBLIC_HOST\",\"port\":$PORT,\"public_key\":\"$PUB\"}"
  echo
fi
