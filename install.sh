#!/usr/bin/env bash
set -euo pipefail

REPO_RAW_BASE="https://raw.githubusercontent.com/eslamifar/linuxWireguardPanel/main"
PANEL_URL="${WG_PANEL_URL:-${REPO_RAW_BASE}/wg-panel.py}"
SERVICE_URL="${WG_SERVICE_URL:-${REPO_RAW_BASE}/wg-panel.service}"
STATUS_SCRIPT_URL="${WG_STATUS_SCRIPT_URL:-${REPO_RAW_BASE}/wg-update-status.sh}"

WG_DIR="/etc/wireguard"
PANEL_PATH="${WG_DIR}/wg-panel.py"
SERVICE_PATH="/etc/systemd/system/wg-panel.service"
STATUS_SCRIPT_PATH="/usr/local/bin/wg-update-status.sh"

WG_IFACE="${WG_IFACE:-wg0}"
WG_SUBNET_PREFIX="${WG_SUBNET_PREFIX:-10.10.0}"
WG_PORT="${WG_PORT:-51820}"
PANEL_HOST="${PANEL_HOST:-0.0.0.0}"
PANEL_PORT="${PANEL_PORT:-8080}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root or with sudo." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

echo "[1/5] Updating Ubuntu packages..."
apt-get update -y
apt-get dist-upgrade -y
apt-get autoremove -y

echo "[2/5] Installing WireGuard and Python/Flask dependencies..."
apt-get install -y --no-install-recommends \
  wireguard \
  wireguard-tools \
  qrencode \
  iptables \
  ca-certificates \
  curl \
  python3 \
  python3-flask

echo "[3/5] Configuring IP forwarding and initial ${WG_IFACE} setup..."
mkdir -p "${WG_DIR}"
cat >/etc/sysctl.d/99-wireguard-panel.conf <<'EOF'
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
EOF
sysctl --system >/dev/null

DEFAULT_IFACE="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')"
if [[ ! -f "${WG_DIR}/server_private.key" || ! -f "${WG_DIR}/server_public.key" ]]; then
  umask 077
  wg genkey | tee "${WG_DIR}/server_private.key" | wg pubkey > "${WG_DIR}/server_public.key"
fi

if [[ ! -f "${WG_DIR}/${WG_IFACE}.conf" ]]; then
  SERVER_PRIV="$(cat "${WG_DIR}/server_private.key")"
  POST_UP="iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT"
  POST_DOWN="iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT"
  if [[ -n "${DEFAULT_IFACE}" ]]; then
    POST_UP="${POST_UP}; iptables -t nat -A POSTROUTING -s ${WG_SUBNET_PREFIX}.0/24 -o ${DEFAULT_IFACE} -j MASQUERADE"
    POST_DOWN="${POST_DOWN}; iptables -t nat -D POSTROUTING -s ${WG_SUBNET_PREFIX}.0/24 -o ${DEFAULT_IFACE} -j MASQUERADE"
  fi

  umask 077
  cat >"${WG_DIR}/${WG_IFACE}.conf" <<EOF
[Interface]
Address = ${WG_SUBNET_PREFIX}.1/24
ListenPort = ${WG_PORT}
PrivateKey = ${SERVER_PRIV}
PostUp = ${POST_UP}
PostDown = ${POST_DOWN}
EOF
fi

chmod 700 "${WG_DIR}"
chmod 600 "${WG_DIR}/server_private.key" "${WG_DIR}/${WG_IFACE}.conf" 2>/dev/null || true

echo "[4/5] Downloading wg-panel.py and helper files..."
if [[ -f "${PANEL_PATH}" ]]; then
  cp -a "${PANEL_PATH}" "/root/wg-panel.py.bak.$(date +%F_%H%M%S)"
fi
curl -fsSL "${PANEL_URL}" -o "${PANEL_PATH}.tmp"
python3 -m py_compile "${PANEL_PATH}.tmp"
mv -f "${PANEL_PATH}.tmp" "${PANEL_PATH}"
chmod 600 "${PANEL_PATH}"

if curl -fsSL "${STATUS_SCRIPT_URL}" -o "${STATUS_SCRIPT_PATH}.tmp" 2>/dev/null; then
  mv -f "${STATUS_SCRIPT_PATH}.tmp" "${STATUS_SCRIPT_PATH}"
  chmod 755 "${STATUS_SCRIPT_PATH}"
else
  rm -f "${STATUS_SCRIPT_PATH}.tmp"
fi

echo "[5/5] Installing and enabling systemd service..."
if curl -fsSL "${SERVICE_URL}" -o "${SERVICE_PATH}.tmp" 2>/dev/null; then
  mv -f "${SERVICE_PATH}.tmp" "${SERVICE_PATH}"
else
  rm -f "${SERVICE_PATH}.tmp"
  cat >"${SERVICE_PATH}" <<EOF
[Unit]
Description=WireGuard Panel
After=network.target wg-quick@${WG_IFACE}.service

[Service]
Environment=WG_PANEL_HOST=${PANEL_HOST}
Environment=WG_PANEL_PORT=${PANEL_PORT}
ExecStart=/usr/bin/python3 ${PANEL_PATH}
Restart=always
RestartSec=5
User=root

[Install]
WantedBy=multi-user.target
EOF
fi

systemctl daemon-reload
systemctl enable --now "wg-quick@${WG_IFACE}.service"
systemctl enable --now wg-panel.service

echo "Installation completed."
systemctl is-active "wg-quick@${WG_IFACE}.service" wg-panel.service || true
SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo "Panel URL: http://${SERVER_IP:-<SERVER-IP>}:${PANEL_PORT}/"