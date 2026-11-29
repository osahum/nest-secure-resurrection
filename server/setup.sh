#!/usr/bin/env bash
# Nest Secure Resurrection — Automated Linux Home Server Setup
# Run as root (sudo ./setup.sh) on a Linux x86_64/arm64 server on the same LAN as Nest Guard.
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
echo " Nest Secure Resurrection — Home Server Installer"
echo " NO WARRANTY / NO SUPPORT — USE AT YOUR OWN RISK"
echo "============================================================"
echo

if [[ ! -f "$ENV_FILE" ]]; then
  echo "No $ENV_FILE found. Let's create one interactively."
  read -r -p "Home server primary LAN IP (Directory IP, e.g. 192.168.1.50): " NSR_DIRECTORY_IP
  read -r -p "Secondary LAN IP #1 on this server (Gateway IP, e.g. 192.168.1.51): " NSR_GATEWAY_IP
  read -r -p "Secondary LAN IP #2 on this server (Pairing IP, e.g. 192.168.1.52): " NSR_PAIRING_IP
  read -r -p "Nest Guard LAN IP (from your router, e.g. 192.168.1.100): " NSR_GUARD_IP
  read -r -p "Nest Guard 16-hex Node ID (e.g. 18b4300000xxxxxx): " NSR_GUARD_NODE_ID
  read -r -p "Nest Guard 16-hex Fabric ID (from guard_status.py): " NSR_FABRIC_ID
  read -r -p "Account label [my-home]: " NSR_ACCOUNT_ID
  NSR_ACCOUNT_ID="${NSR_ACCOUNT_ID:-my-home}"
  read -r -p "API bind host [0.0.0.0]: " NSR_API_HOST
  NSR_API_HOST="${NSR_API_HOST:-0.0.0.0}"
  read -r -p "API bind port [8420]: " NSR_API_PORT
  NSR_API_PORT="${NSR_API_PORT:-8420}"

  cat > "$ENV_FILE" <<EOF
NSR_DIRECTORY_IP=${NSR_DIRECTORY_IP}
NSR_GATEWAY_IP=${NSR_GATEWAY_IP}
NSR_PAIRING_IP=${NSR_PAIRING_IP}
NSR_GUARD_IP=${NSR_GUARD_IP}
NSR_GUARD_NODE_ID=${NSR_GUARD_NODE_ID}
NSR_FABRIC_ID=${NSR_FABRIC_ID}
NSR_ACCOUNT_ID=${NSR_ACCOUNT_ID}
NSR_SUBJECT=nest-secure-local
NSR_ALLOWED_PEER_IDS=
NSR_DOCKER_IMAGE=${IMAGE_NAME}
NSR_API_HOST=${NSR_API_HOST}
NSR_API_PORT=${NSR_API_PORT}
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

echo "[3/5] Generating local secp224r1 OpenWeave PKI & service-config.weave..."
if [[ ! -f "${DATA_DIR}/service-identity-v2/service-config.weave" ]]; then
  WEAVE_TOOL=/usr/local/bin/weave python3 "${INSTALL_DIR}/owner-service-v2/create_owner_pki_v2.py" \
    --directory-host "${NSR_DIRECTORY_IP}" \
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
echo " API listening on: http://${NSR_DIRECTORY_IP}:${NSR_API_PORT}"
echo " API Bearer Token file (keep private!):"
echo "   ${DATA_DIR}/owner-service-v2/accounts/api-token"
echo
echo " Next steps:"
echo "   1. Enroll your Nest Guard (prompts for 6-char Entry Key):"
echo "      sudo bash -c 'set -a; source ${ENV_FILE}; set +a; python3 ${INSTALL_DIR}/guard_enroll.py'"
echo "   2. Retrieve your API Bearer Token for the Android app:"
echo "      sudo cat ${DATA_DIR}/owner-service-v2/accounts/api-token"
echo "============================================================"
