#!/usr/bin/env bash
# Install the Stew Vision worker on Ubuntu 22.04 and run it on :9200.
# Usage: VISION_TOKEN=... bash install.sh
set -euo pipefail
: "${VISION_TOKEN:?set VISION_TOKEN}"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3-pip python3-venv tesseract-ocr tesseract-ocr-eng \
  libzbar0 libgl1 libglib2.0-0 fonts-dejavu-core >/dev/null

id -u vision &>/dev/null || useradd -r -m -d /opt/stew-vision vision
mkdir -p /opt/stew-vision/app
BASE="https://raw.githubusercontent.com/emmanuelerogian723-alt/stew-cloud-engine/main/vision-worker"
curl -fsSL "$BASE/app.py" -o /opt/stew-vision/app/app.py
curl -fsSL "$BASE/requirements.txt" -o /opt/stew-vision/app/requirements.txt

python3 -m venv /opt/stew-vision/venv
/opt/stew-vision/venv/bin/pip install --quiet --upgrade pip wheel
# PaddlePaddle is the primary engine; RapidOCR and Tesseract are fallbacks.
/opt/stew-vision/venv/bin/pip install --quiet -r /opt/stew-vision/app/requirements.txt

cat > /etc/systemd/system/stew-vision.service <<UNIT
[Unit]
Description=Stew Vision OCR worker
After=network-online.target
[Service]
User=vision
WorkingDirectory=/opt/stew-vision/app
Environment=VISION_TOKEN=$VISION_TOKEN
Environment=VISION_MAX_SIDE=2600
ExecStart=/opt/stew-vision/venv/bin/uvicorn app:app --host 0.0.0.0 --port 9200 --workers 1 --timeout-keep-alive 75
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
UNIT
chown -R vision:vision /opt/stew-vision
systemctl daemon-reload
systemctl enable --now stew-vision
sleep 5
echo "=== ENGINES ==="
curl -s -H "X-Vision-Token: $VISION_TOKEN" http://127.0.0.1:9200/health || true
echo
