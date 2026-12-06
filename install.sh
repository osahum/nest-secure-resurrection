#!/usr/bin/env bash
# Nest Secure Resurrection — easy installer (Docker Compose + browser Setup Portal)
#
#   sudo ./install.sh
#   # or:
#   curl -fsSL https://raw.githubusercontent.com/osahum/nest-secure-resurrection/main/install.sh | sudo bash
#
# What it does:
#   1. Checks for Docker (offers to install it if missing).
#   2. Optionally enables the local Apple HomeKit Bridge overlay.
#   3. Optionally opens the required LAN ports in ufw or firewalld.
#   4. Downloads the server image (or builds it when no published image is available).
#   5. Starts the stack and prints a link + scannable QR code for the Setup Portal.
#
# Everything else — finding the Guard, the Entry Key, pairing — happens in the browser.
# The classic terminal installer is still available as server/setup.sh.
#
# NO WARRANTY / NO SUPPORT — USE AT YOUR OWN RISK. See DISCLAIMER.md.
set -euo pipefail

REPO_SLUG="${NSR_REPO:-osahum/nest-secure-resurrection}"
REPO_REF="${NSR_REF:-v1.1.3}"
TARGET_DIR="${NSR_INSTALL_PATH:-/opt/nest-secure-resurrection}"
API_PORT_DEFAULT="8420"
HOMEKIT_PORT_DEFAULT="51826"

say()  { printf '%s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# Read answers from the terminal even when the script itself arrives on stdin (curl | bash).
ask_yes_no() {
  local prompt="$1" answer=""
  if [[ -r /dev/tty ]]; then
    read -r -p "$prompt [y/N] " answer < /dev/tty || true
  fi
  case "$answer" in
    [yY]|[yY][eE][sS]) return 0 ;;
    *) return 1 ;;
  esac
}

ask_yes_no_default_yes() {
  local prompt="$1" answer=""
  if [[ ! -r /dev/tty ]]; then
    return 1
  fi
  read -r -p "$prompt [Y/n] " answer < /dev/tty || true
  case "$answer" in
    ""|[yY]|[yY][eE][sS]) return 0 ;;
    *) return 1 ;;
  esac
}

is_truthy() {
  case "${1:-}" in
    1|[tT][rR][uU][eE]|[yY][eE][sS]|[oO][nN]) return 0 ;;
    *) return 1 ;;
  esac
}

upsert_env_var() {
  local key="$1" val="$2" file=".env" tmp
  tmp="$(mktemp "${file}.XXXXXX")"
  if [[ -f "$file" ]]; then
    grep -v -E "^${key}=" "$file" > "$tmp" || true
  fi
  printf '%s=%s\n' "$key" "$val" >> "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$file"
}

is_private_cidr() {
  case "${1:-}" in
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*) return 0 ;;
    *) return 1 ;;
  esac
}

detect_lan_ip() {
  local ip_addr=""
  if command -v ip >/dev/null 2>&1; then
    ip_addr="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit }}')"
  fi
  if [[ -z "$ip_addr" ]] && command -v hostname >/dev/null 2>&1; then
    ip_addr="$(hostname -I 2>/dev/null | awk '{print $1}')"
  fi
  printf '%s' "$ip_addr"
}

detect_lan_iface() {
  local iface=""
  if command -v ip >/dev/null 2>&1; then
    iface="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')"
  fi
  printf '%s' "$iface"
}

detect_lan_cidr() {
  local iface="$1" cidr=""
  if [[ -n "$iface" ]] && command -v ip >/dev/null 2>&1; then
    cidr="$(ip -4 -o addr show dev "$iface" scope global 2>/dev/null | awk '{print $4; exit}')"
  fi
  if [[ -n "$cidr" ]] && command -v python3 >/dev/null 2>&1; then
    cidr="$(python3 -c 'import ipaddress, sys; print(ipaddress.IPv4Interface(sys.argv[1]).network)' "$cidr" 2>/dev/null || printf '%s' "$cidr")"
  fi
  printf '%s' "$cidr"
}

unique_ports() {
  local seen=" " out="" p
  for p in "$@"; do
    [[ -n "$p" ]] || continue
    case "$seen" in
      *" $p "*) ;;
      *)
        seen="${seen}${p} "
        out="${out:+${out} }${p}"
        ;;
    esac
  done
  printf '%s' "$out"
}

configure_firewall() {
  local weave_ports="$1" api_port="$2" homekit_enabled="$3" homekit_port="$4"
  local fw_tool="" lan_iface="" lan_cidr="" fw_zone="" scope_desc="" port_summary="" p

  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | head -n 1 | grep -qi 'Status: active'; then
    fw_tool="ufw"
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    fw_tool="firewalld"
  else
    return 1
  fi

  lan_iface="$(detect_lan_iface)"
  lan_cidr="$(detect_lan_cidr "$lan_iface")"

  port_summary="${weave_ports// /, } (TCP/UDP), ${api_port} (TCP)"
  if [[ "$homekit_enabled" == "1" ]]; then
    port_summary="${port_summary}, ${homekit_port} (TCP), 5353 (UDP)"
  fi

  say
  if [[ "$fw_tool" == "ufw" ]]; then
    if is_private_cidr "$lan_cidr"; then
      scope_desc="from LAN ${lan_cidr}"
    else
      scope_desc="in ufw"
    fi
    say "Detected active firewall: ufw."
    say "Ports needed: ${port_summary} (${scope_desc})."
    if ! ask_yes_no_default_yes "Open these ports in ufw now?"; then
      say "Skipping ufw changes."
      return 1
    fi
    if is_private_cidr "$lan_cidr"; then
      for p in $weave_ports; do
        ufw allow from "$lan_cidr" to any port "$p" proto tcp comment "Nest Secure Resurrection Weave" >/dev/null || { warn "Failed to add ufw rule for ${p}/tcp."; return 1; }
        ufw allow from "$lan_cidr" to any port "$p" proto udp comment "Nest Secure Resurrection Weave" >/dev/null || { warn "Failed to add ufw rule for ${p}/udp."; return 1; }
      done
      ufw allow from "$lan_cidr" to any port "$api_port" proto tcp comment "Nest Secure Resurrection Portal/API" >/dev/null || { warn "Failed to add ufw rule for ${api_port}/tcp."; return 1; }
      if [[ "$homekit_enabled" == "1" ]]; then
        ufw allow from "$lan_cidr" to any port "$homekit_port" proto tcp comment "Nest Secure Resurrection HomeKit" >/dev/null || { warn "Failed to add ufw rule for ${homekit_port}/tcp."; return 1; }
        ufw allow from "$lan_cidr" to any port 5353 proto udp comment "Nest Secure Resurrection mDNS" >/dev/null || { warn "Failed to add ufw rule for 5353/udp."; return 1; }
      fi
    else
      for p in $weave_ports; do
        ufw allow "${p}/tcp" comment "Nest Secure Resurrection Weave" >/dev/null || { warn "Failed to add ufw rule for ${p}/tcp."; return 1; }
        ufw allow "${p}/udp" comment "Nest Secure Resurrection Weave" >/dev/null || { warn "Failed to add ufw rule for ${p}/udp."; return 1; }
      done
      ufw allow "${api_port}/tcp" comment "Nest Secure Resurrection Portal/API" >/dev/null || { warn "Failed to add ufw rule for ${api_port}/tcp."; return 1; }
      if [[ "$homekit_enabled" == "1" ]]; then
        ufw allow "${homekit_port}/tcp" comment "Nest Secure Resurrection HomeKit" >/dev/null || { warn "Failed to add ufw rule for ${homekit_port}/tcp."; return 1; }
        ufw allow 5353/udp comment "Nest Secure Resurrection mDNS" >/dev/null || { warn "Failed to add ufw rule for 5353/udp."; return 1; }
      fi
    fi
    say "Opened firewall ports in ufw (${scope_desc})."
    return 0
  fi

  # firewalld
  if [[ -n "$lan_iface" ]]; then
    fw_zone="$(firewall-cmd --get-zone-of-interface="$lan_iface" 2>/dev/null || true)"
  fi
  if [[ -z "$fw_zone" || "$fw_zone" == "no zone" ]]; then
    fw_zone="$(firewall-cmd --get-default-zone 2>/dev/null || printf 'public')"
  fi
  say "Detected active firewall: firewalld (zone: ${fw_zone})."
  say "Ports needed: ${port_summary}."
  if ! ask_yes_no_default_yes "Open these ports in firewalld zone '${fw_zone}' now?"; then
    say "Skipping firewalld changes."
    return 1
  fi
  for p in $weave_ports; do
    firewall-cmd --permanent --zone="$fw_zone" --add-port="${p}/tcp" >/dev/null || { warn "Failed to add firewalld rule for ${p}/tcp."; return 1; }
    firewall-cmd --permanent --zone="$fw_zone" --add-port="${p}/udp" >/dev/null || { warn "Failed to add firewalld rule for ${p}/udp."; return 1; }
  done
  firewall-cmd --permanent --zone="$fw_zone" --add-port="${api_port}/tcp" >/dev/null || { warn "Failed to add firewalld rule for ${api_port}/tcp."; return 1; }
  if [[ "$homekit_enabled" == "1" ]]; then
    firewall-cmd --permanent --zone="$fw_zone" --add-port="${homekit_port}/tcp" >/dev/null || { warn "Failed to add firewalld rule for ${homekit_port}/tcp."; return 1; }
    firewall-cmd --permanent --zone="$fw_zone" --add-port="5353/udp" >/dev/null || { warn "Failed to add firewalld rule for 5353/udp."; return 1; }
  fi
  firewall-cmd --reload >/dev/null || { warn "Failed to reload firewalld."; return 1; }
  say "Opened firewall ports in firewalld zone '${fw_zone}'."
  return 0
}

print_portal_qr() {
  local url="$1" py_code
  [[ -n "${HOST_IP:-}" ]] || return 1
  py_code='import sys; sys.path.insert(0, sys.argv[1]); import nsr_pair_qr; print(nsr_pair_qr.render_terminal_qr(sys.stdin.read().strip()))'
  if printf '%s' "$url" | docker compose exec -T app python3 -c "$py_code" /opt/nest-guard-enrollment/owner-service-v2 2>/dev/null; then
    return 0
  fi
  if command -v python3 >/dev/null 2>&1 && [[ -f "${PROJECT_DIR}/server/owner-service/nsr_pair_qr.py" ]]; then
    if printf '%s' "$url" | python3 -c "$py_code" "${PROJECT_DIR}/server/owner-service" 2>/dev/null; then
      return 0
    fi
  fi
  return 1
}

say "============================================================"
say " Nest Secure Resurrection — easy installer"
say " NO WARRANTY / NO SUPPORT — USE AT YOUR OWN RISK"
say "============================================================"

[[ "$(uname -s)" == "Linux" ]] || die "This installer is for Linux servers (Raspberry Pi, mini-PC, NAS shell). On other systems run 'docker compose up -d' from this folder with Docker Desktop."
[[ "${EUID}" -eq 0 ]] || die "Please run as root: sudo $0"

# ── 1. Docker ────────────────────────────────────────────────────────────────
if ! command -v docker >/dev/null 2>&1; then
  say
  say "Docker is not installed."
  if ask_yes_no "Install Docker now using Docker's official script (https://get.docker.com)?"; then
    command -v curl >/dev/null 2>&1 || die "curl is needed to download Docker. Install curl and run this again."
    curl -fsSL https://get.docker.com | sh
  else
    die "Docker is required. Install it (https://docs.docker.com/engine/install/) and run this again."
  fi
fi
docker info >/dev/null 2>&1 || die "Docker is installed but not running. Start it (sudo systemctl start docker) and run this again."
docker compose version >/dev/null 2>&1 || die "The Docker Compose plugin is missing. Install 'docker-compose-plugin' and run this again."

# ── 2. Refuse to fight a classic install for the same ports ──────────────────
if docker ps --format '{{.Names}}' | grep -Eq '^wyse-owner-(directory|pairing|gateway)$'; then
  die "A classic install (server/setup.sh) is already running on this machine and uses the same ports. Keep using it, or stop it first: docker rm -f wyse-owner-directory wyse-owner-pairing wyse-owner-gateway && systemctl disable --now nest-guard-api"
fi

# ── 3. Project files ─────────────────────────────────────────────────────────
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
if [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/docker-compose.yml" && -d "$SCRIPT_DIR/server" ]]; then
  PROJECT_DIR="$SCRIPT_DIR"
else
  command -v curl >/dev/null 2>&1 || die "curl is needed to download the project files."
  command -v tar >/dev/null 2>&1 || die "tar is needed to unpack the project files."
  say
  say "Downloading project files to ${TARGET_DIR} ..."
  mkdir -p "$TARGET_DIR"
  curl -fsSL "https://github.com/${REPO_SLUG}/archive/${REPO_REF}.tar.gz" \
    | tar -xz -C "$TARGET_DIR" --strip-components=1 --exclude='android' --exclude='ios'
  PROJECT_DIR="$TARGET_DIR"
fi
cd "$PROJECT_DIR"

# ── 4. Settings (.env next to docker-compose.yml) ────────────────────────────
HOST_IP="$(detect_lan_ip)"
if [[ ! -f .env ]]; then
  {
    echo "# Nest Secure Resurrection — settings for docker-compose.yml"
    echo "NSR_HOST_IP=${HOST_IP}"
  } > .env
  chmod 600 .env
  say "Wrote ${PROJECT_DIR}/.env (this server's address: ${HOST_IP:-unknown})"
fi
set -a
# shellcheck source=/dev/null
source ./.env
set +a

compose_version_at_least() {
  local req_maj="$1" req_min="$2" raw="" clean="" maj=0 min=0
  raw="$(docker compose version --short 2>/dev/null || docker compose version 2>/dev/null || true)"
  clean="$(printf '%s' "$raw" | sed -n 's/.*[^0-9]\([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p; s/^v*\([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p' | head -n 1)"
  [[ -n "$clean" ]] || return 1
  maj="${clean%%.*}"
  min="${clean#*.}"
  if (( maj > req_maj )) || (( maj == req_maj && min >= req_min )); then
    return 0
  fi
  return 1
}

# Optional Apple HomeKit Bridge overlay (Docker Compose host-network mode for mDNS)
# Only prompt once unless NSR_HOMEKIT_ENABLED is not yet recorded in .env.
if ! grep -qE '^NSR_HOMEKIT_ENABLED=' .env 2>/dev/null; then
  say
  say "Optional: Apple HomeKit Bridge exposes Nest Guard and Nest Detect sensors"
  say "natively in Apple Home & Siri over your local LAN (no cloud required)."
  if ask_yes_no "Enable the Apple HomeKit Bridge in Docker Compose?"; then
    if ! compose_version_at_least 2 24; then
      warn "Docker Compose v2.24 or newer is required for docker-compose.homekit.yml (found: $(docker compose version --short 2>/dev/null || echo unknown))."
      warn "Update docker-compose-plugin first, then enable HomeKit in ${PROJECT_DIR}/.env."
      upsert_env_var "NSR_HOMEKIT_ENABLED" "0"
    else
      if [[ -n "${COMPOSE_FILE:-}" ]]; then
        case ":${COMPOSE_FILE}:" in
          *:docker-compose.homekit.yml:*) ;;
          *) upsert_env_var "COMPOSE_FILE" "${COMPOSE_FILE}:docker-compose.homekit.yml" ;;
        esac
      else
        upsert_env_var "COMPOSE_FILE" "docker-compose.yml:docker-compose.homekit.yml"
      fi
      upsert_env_var "NSR_HOMEKIT_ENABLED" "1"
      say "Enabled Apple HomeKit Bridge in ${PROJECT_DIR}/.env (docker-compose.homekit.yml)."
    fi
  else
    upsert_env_var "NSR_HOMEKIT_ENABLED" "0"
  fi
elif is_truthy "${NSR_HOMEKIT_ENABLED:-0}" && ! compose_version_at_least 2 24; then
  die "docker-compose.homekit.yml requires Docker Compose v2.24+ (found: $(docker compose version --short 2>/dev/null || echo unknown)). Upgrade docker-compose-plugin or set NSR_HOMEKIT_ENABLED=0 in ${PROJECT_DIR}/.env."
fi

set -a
# shellcheck source=/dev/null
source ./.env
set +a

HOST_IP="${NSR_HOST_IP:-$HOST_IP}"
API_PORT="${NSR_API_PORT:-$API_PORT_DEFAULT}"
DATA_PATH="${NSR_DATA_PATH:-./data}"
HOMEKIT_ENABLED="0"
if is_truthy "${NSR_HOMEKIT_ENABLED:-0}"; then
  HOMEKIT_ENABLED="1"
fi
HOMEKIT_PORT="${NSR_HOMEKIT_PORT:-$HOMEKIT_PORT_DEFAULT}"
GW_PORT="${NSR_GATEWAY_PORT:-11095}"
DIR_PORT="${NSR_DIRECTORY_PORT:-11096}"
PAIR_PORT="${NSR_PAIRING_PORT:-11097}"
WEAVE_PORTS="$(unique_ports "$GW_PORT" "$DIR_PORT" "$PAIR_PORT")"

# ── 5. Firewall auto-helper (ufw / firewalld) ────────────────────────────────
FIREWALL_CONFIGURED="0"
if configure_firewall "$WEAVE_PORTS" "$API_PORT" "$HOMEKIT_ENABLED" "$HOMEKIT_PORT"; then
  FIREWALL_CONFIGURED="1"
fi

# ── 6. The Weave tunnel needs the TUN device ─────────────────────────────────
if [[ ! -c /dev/net/tun ]]; then
  modprobe tun 2>/dev/null || true
fi
[[ -c /dev/net/tun ]] || warn "/dev/net/tun is missing. The gateway cannot start without it (try: sudo modprobe tun)."

# ── 7. Image: download the published one, otherwise build it here ────────────
say
say "[1/3] Getting the server image ..."
if docker compose pull --quiet 2>/dev/null; then
  say "      Downloaded."
else
  say "      No published image available — building it on this machine instead."
  say "      This compiles OpenWeave and takes about 10–20 minutes (longer on a Raspberry Pi)."
  docker compose -f docker-compose.yml -f docker-compose.build.yml build
fi

# ── 8. Start ─────────────────────────────────────────────────────────────────
say "[2/3] Starting the stack ..."
mkdir -p "$DATA_PATH"
docker compose up -d

say "[3/3] Waiting for the Setup Portal ..."
TOKEN_FILE="${DATA_PATH}/owner-service-v2/accounts/api-token"
for _ in $(seq 1 60); do
  [[ -s "$TOKEN_FILE" ]] && break
  sleep 1
done
[[ -s "$TOKEN_FILE" ]] || die "The server did not start. Check: docker compose -f ${PROJECT_DIR}/docker-compose.yml logs app"
TOKEN="$(tr -d '[:space:]' < "$TOKEN_FILE")"
PORTAL_URL="http://${HOST_IP:-<this-server-address>}:${API_PORT}/#token=${TOKEN}"

say
say "============================================================"
say " Installed. Finish setup in your browser:"
say
say "   ${PORTAL_URL}"
say
if print_portal_qr "$PORTAL_URL"; then
  say
  say " Scan the QR code above with your phone camera to open the"
  say " Setup Portal directly in your phone browser (same network)."
fi
say " Open that link from a computer or phone on the same network."
say " It contains your private access key — do not share it."
say
if [[ "$HOMEKIT_ENABLED" == "1" ]]; then
  say " Apple HomeKit Bridge is enabled (TCP ${HOMEKIT_PORT} + mDNS UDP 5353)."
  say " Find your Apple Home pairing code in the Setup Portal or via:"
  say "   docker compose logs app | grep wyse-homekit"
  say
fi
if [[ "$FIREWALL_CONFIGURED" == "1" ]]; then
  say " Firewall rules were added automatically for your local network."
else
  say " If the Guard cannot connect later, allow these through this"
  say " server's firewall from your home network:"
  if [[ "$HOMEKIT_ENABLED" == "1" ]]; then
    say "   ${WEAVE_PORTS// /, } (TCP and UDP), ${API_PORT} (TCP), ${HOMEKIT_PORT} (TCP), and 5353 (UDP)"
  else
    say "   ${WEAVE_PORTS// /, } (TCP and UDP) and ${API_PORT} (TCP)"
  fi
fi
say
say " Useful commands (run in ${PROJECT_DIR}):"
say "   docker compose ps        what is running"
say "   docker compose logs -f   live logs"
say "   docker compose down      stop everything (your data stays in ${DATA_PATH})"
say "============================================================"
