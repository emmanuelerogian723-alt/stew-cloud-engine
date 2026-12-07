#!/usr/bin/env bash
# Bring one Stew VPN node up on a fresh Ubuntu 22.04 host, then register it.
# This is a thin wrapper around scripts/stew-node.sh so there is one install path.
#
# Usage: STEW_NODE_TOKEN=... COUNTRY=se PUBLIC_HOST=1.2.3.4 ./vpn-node.sh
set -euo pipefail
COUNTRY="${COUNTRY:-se}"; PUBLIC_HOST="${PUBLIC_HOST:?set PUBLIC_HOST to the node public IP or DNS}"
RAW="https://raw.githubusercontent.com/emmanuelerogian723-alt/stew-cloud-engine/main/scripts/stew-node.sh"
curl -fsSL "$RAW" | bash -s -- --public-ip "$PUBLIC_HOST" --token "${STEW_NODE_TOKEN:-}"
echo
echo "register with: POST /v1/vpn/nodes {country: $COUNTRY, host: $PUBLIC_HOST}"
