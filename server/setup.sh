#!/usr/bin/env bash
# Nest Secure Resurrection — Automated Linux Server Setup
# Works on EITHER a local Home LAN Linux server OR a single-IP Cloud VPS!
# Run as root: sudo ./setup.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="/etc/nest-secure-resurrection.env"
INSTALL_DIR="/opt/nest-guard-enrollment"
DATA_DIR="/var/lib/nest-guard-controller"
IMAGE_NAME="${NSR_DOCKER_IMAGE:-nest-secure-resurrection:latest}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root: sudo $0" >&2
  exit 1
fi

for cmd in docker python3 openssl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Missing required dependency: $cmd" >&2
    exit 1
  fi
done

echo "============================================================"
echo " Nest Secure Resurrection — Server Installer"
echo " NO WARRANTY / NO SUPPORT — USE AT YOUR OWN RISK"
echo "============================================================"
echo

DEPLOY_MODE="lan"
if [[ ! -f "$ENV_FILE" ]]; then
  echo "Choose deployment mode:"
  echo "  1) Local Home Server (3 static LAN IPs on port 11095) [Recommended for local privacy]"
  echo "  2) Direct Cloud VPS (1 public IP/domain on ports 11095/11096/11097 — zero home server)"
  read -r -p "Selection [1]: " mode_choice
  mode_choice="${mode_choice:-1}"

  if [[ "$mode_choice" == "2" ]]; then
    DEPLOY_MODE="vps"
    read -r -p "VPS public IPv4 or domain name (e.g. 203.0.113.10 or guard.example.com): " NSR_ADVERTISE_HOST
    NSR_DIRECTORY_IP="0.0.0.0"
    NSR_GATEWAY_IP="0.0.0.0"
    NSR_PAIRING_IP="0.0.0.0"
    NSR_DIRECTORY_PORT="11095"
    NSR_GATEWAY_PORT="11096"
    NSR_PAIRING_PORT="11097"
    NSR_GUARD_IP=""
    NSR_API_HOST="127.0.0.1"
    NSR_API_PORT="8420"
  else
    DEPLOY_MODE="lan"
    read -r -p "Home server primary LAN IP (Directory IP, e.g. 192.168.1.50): " NSR_DIRECTORY_IP
    read -r -p "Secondary LAN IP #1 on this server (Gateway IP, e.g. 192.168.1.51): " NSR_GATEWAY_IP
    read -r -p "Secondary LAN IP #2 on this server (Pairing IP, e.g. 192.168.1.52): " NSR_PAIRING_IP
    read -r -p "Nest Guard LAN IP (from your router, e.g. 192.168.1.100): " NSR_GUARD_IP
    NSR_ADVERTISE_HOST="${NSR_DIRECTORY_IP}"
    NSR_DIRECTORY_PORT="11095"
    NSR_GATEWAY_PORT="11095"
    NSR_PAIRING_PORT="11095"
    read -r -p "API bind host [0.0.0.0]: " NSR_API_HOST
    NSR_API_HOST="${NSR_API_HOST:-0.0.0.0}"
    read -r -p "API bind port [8420]: " NSR_API_PORT
    NSR_API_PORT="${NSR_API_PORT:-8420}"
  fi

  read -r -p "Nest Guard 16-hex Node ID (from guard_ble_provision.py): " NSR_GUARD_NODE_ID
  read -r -p "Nest Guard 16-hex Fabric ID (from guard_ble_provision.py): " NSR_FABRIC_ID
  read -r -p "Account label [my-home]: " NSR_ACCOUNT_ID
  NSR_ACCOUNT_ID="${NSR_ACCOUNT_ID:-my-home}"

  cat > "$ENV_FILE" <<EOF
NSR_DEPLOY_MODE=${DEPLOY_MODE}
NSR_DIRECTORY_IP=${NSR_DIRECTORY_IP}
NSR_GATEWAY_IP=${NSR_GATEWAY_IP}
NSR_PAIRING_IP=${NSR_PAIRING_IP}
NSR_ADVERTISE_HOST=${NSR_ADVERTISE_HOST}
NSR_DIRECTORY_PORT=${NSR_DIRECTORY_PORT}
NSR_GATEWAY_PORT=${NSR_GATEWAY_PORT}
NSR_PAIRING_PORT=${NSR_PAIRING_PORT}
NSR_GUARD_IP=${NSR_GUARD_IP}
NSR_GUARD_NODE_ID=${NSR_GUARD_NODE_ID}
NSR_FABRIC_ID=${NSR_FABRIC_ID}
NSR_ACCOUNT_ID=${NSR_ACCOUNT_ID}
NSR_SUBJECT=nest-secure-local
NSR_ALLOWED_PEER_IDS=
NSR_DOCKER_IMAGE=${IMAGE_NAME}
NSR_API_HOST=${NSR_API_HOST}
NSR_API_PORT=${NSR_API_PORT}
NSR_GHOME_ENABLED=0
EOF
  chmod 600 "$ENV_FILE"
  echo "Wrote $ENV_FILE"
fi

set -a
# shellcheck source=/dev/null
source "$ENV_FILE"
set +a

echo "[1/5] Building Docker image ${IMAGE_NAME} (compiles OpenWeave + owner-service-v2)..."
docker build -t "${IMAGE_NAME}" "${SCRIPT_DIR}"

echo "[2/5] Installing binaries, Python OpenWeave bindings, and server scripts to ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}/owner-service-v2" "${DATA_DIR}"
cid="$(docker create "${IMAGE_NAME}")"
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
docker cp "${cid}:/usr/local/bin/owner-service-v2" "${INSTALL_DIR}/owner-service-v2/owner-service-v2"
docker cp "${cid}:/usr/local/bin/weave" /usr/local/bin/weave
rm -rf "${INSTALL_DIR}/openweave"
docker cp "${cid}:/opt/openweave-python/openweave" "${INSTALL_DIR}/openweave"
chmod 755 "${INSTALL_DIR}/owner-service-v2/owner-service-v2" /usr/local/bin/weave

cp -f "${SCRIPT_DIR}"/enrollment/*.py "${INSTALL_DIR}/"
cp -f "${SCRIPT_DIR}"/owner-service/*.py "${INSTALL_DIR}/owner-service-v2/"
chmod 755 "${INSTALL_DIR}"/*.py "${INSTALL_DIR}"/owner-service-v2/*.py

echo "[3/5] Generating local secp224r1 OpenWeave PKI & service-config.weave (inside Docker image)..."
if [[ ! -f "${DATA_DIR}/service-identity-v2/service-config.weave" ]]; then
  docker run --rm \
    --entrypoint python3 \
    -e WEAVE_TOOL=/usr/local/bin/weave \
    -v "${INSTALL_DIR}/owner-service-v2:/scripts:ro" \
    -v "${DATA_DIR}:${DATA_DIR}" \
    "${IMAGE_NAME}" \
    /scripts/create_owner_pki_v2.py \
    --directory-host "${NSR_ADVERTISE_HOST:-${NSR_DIRECTORY_IP}}" \
    --directory-port "${NSR_DIRECTORY_PORT:-11095}" \
    --subject "${NSR_SUBJECT:-nest-secure-local}"
else
  echo "  Existing PKI detected at ${DATA_DIR}/service-identity-v2 — preserving."
fi

echo "[4/5] Deploying OpenWeave owner containers (directory, pairing, gateway)..."
python3 "${INSTALL_DIR}/owner-service-v2/deploy_owner_service_v2.py"

echo "[5/5] Installing and starting nest-guard-api systemd service..."
cp -f "${SCRIPT_DIR}/systemd/nest-guard-api.service" /etc/systemd/system/nest-guard-api.service
systemctl daemon-reload
systemctl enable --now nest-guard-api.service

sleep 2
systemctl is-active --quiet nest-guard-api.service

echo
echo "============================================================"
echo " Installation complete!"
echo " API listening on: http://${NSR_API_HOST}:${NSR_API_PORT}"
echo " API Bearer Token file (keep private!):"
echo "   ${DATA_DIR}/owner-service-v2/accounts/api-token"
echo
if [[ "${NSR_DEPLOY_MODE:-lan}" == "vps" ]]; then
  echo " Next steps (Direct Cloud VPS mode):"
  echo "   1. Open firewall ports 11095, 11096, 11097 (TCP & UDP) + 443 (TCP for HTTPS reverse proxy)."
  echo "   2. Issue a one-time pairing token on this VPS:"
  echo "      sudo python3 ${INSTALL_DIR}/enrollment.py --database ${DATA_DIR}/owner-service-v2/accounts/accounts.sqlite issue \\"
  echo "        --node ${NSR_GUARD_NODE_ID} --fabric ${NSR_FABRIC_ID} --service 18b4300100000001 --account ${NSR_ACCOUNT_ID} --token-file /tmp/pairing-token.txt"
  echo "   3. Copy /var/lib/nest-guard-controller/service-identity-v2/service-config.weave and /tmp/pairing-token.txt"
  echo "      to a laptop/Mac near your Nest Guard, then run:"
  echo "      python3 server/enrollment/guard_ble_provision.py --register-service --service-config service-config.weave --pairing-token /tmp/pairing-token.txt --account-id ${NSR_ACCOUNT_ID}"
  echo "   4. Put Caddy/Nginx HTTPS in front of 127.0.0.1:${NSR_API_PORT} and connect the Android or iOS app."
else
  echo " Next steps (Home LAN Server mode):"
  echo "   1. Enroll your Nest Guard (prompts for 6-char Entry Key):"
  echo "      sudo bash -c 'set -a; source ${ENV_FILE}; set +a; python3 ${INSTALL_DIR}/guard_enroll.py'"
  echo "   2. Connect your iPhone or Android app in 1 scan (prints terminal QR + browser Setup Portal link):"
  echo "      sudo python3 ${INSTALL_DIR}/owner-service-v2/nsr_pair_qr.py"
fi
echo
python3 "${INSTALL_DIR}/owner-service-v2/nsr_pair_qr.py" --port "${NSR_API_PORT}" --token-file "${DATA_DIR}/owner-service-v2/accounts/api-token" || true
echo "============================================================"
