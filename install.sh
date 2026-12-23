#!/usr/bin/env bash
set -euo pipefail

REPO_RAW_BASE="https://raw.githubusercontent.com/eslamifar/linuxWireguardPanel/main"
PANEL_URL="${WG_PANEL_URL:-${REPO_RAW_BASE}/wg-panel.py}"
SERVICE_URL="${WG_SERVICE_URL:-${REPO_RAW_BASE}/wg-panel.service}"
STATUS_SCRIPT_URL="${WG_STATUS_SCRIPT_URL:-${REPO_RAW_BASE}/wg-update-status.sh}"

WG_DIR="/etc/wireguard"
PANEL_PATH="${WG_DIR}/wg-panel.py"
SERVICE_PATH="/etc/systemd/system/wg-panel.service"
OVERRIDE_DIR="/etc/systemd/system/wg-panel.service.d"
STATUS_SCRIPT_PATH="/usr/local/bin/wg-update-status.sh"
STATUS_SERVICE_PATH="/etc/systemd/system/wg-update-status.service"
STATUS_TIMER_PATH="/etc/systemd/system/wg-update-status.timer"

WG_IFACE="${WG_IFACE:-wg0}"
WG_SUBNET_PREFIX="${WG_SUBNET_PREFIX:-10.10.0}"
WG_PORT="${WG_PORT:-51820}"
PANEL_HOST="${PANEL_HOST:-}"
PANEL_PORT="${PANEL_PORT:-8080}"
CLIENTS_DIR="${CLIENTS_DIR:-/home/pardeew/wireguard-clients}"

detect_panel_host() {
  local ip=""

  # 1. Preferred source IP for the default route (queries kernel table only; sends no packets)
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk -v wg="${WG_IFACE}" -v pfx="${WG_SUBNET_PREFIX}." '
    {
      dev=""; src=""
      for (i=1; i<NF; i++) {
        if ($i == "dev") dev=$(i+1)
        if ($i == "src") src=$(i+1)
      }
      if (src != "" && dev != wg && src !~ /^127\./ && index(src, pfx) != 1) { print src; exit }
    }' || true)"

  # 2. Fallback: first global IPv4 address on the default-route interface
  if [[ -z "${ip}" && -n "${DEFAULT_IFACE}" && "${DEFAULT_IFACE}" != "${WG_IFACE}" ]]; then
    ip="$(ip -4 -o addr show dev "${DEFAULT_IFACE}" scope global 2>/dev/null \
      | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)"
  fi

  # 3. Fallback: first non-loopback, non-VPN IPv4 address from hostname -I
  if [[ -z "${ip}" ]]; then
    ip="$(hostname -I 2>/dev/null | tr ' ' '\n' \
      | awk -v pfx="${WG_SUBNET_PREFIX}." '
        /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $0 !~ /^127\./ && index($0, pfx) != 1 { print; exit }' || true)"
  fi

  # 4. Final fallback if no interface IP could be detected
  printf '%s\n' "${ip:-0.0.0.0}"
}

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root or with sudo." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

echo "[1/5] Updating Ubuntu packages..."
apt-get update -y
apt-get dist-upgrade -y
apt-get autoremove -y

echo "[2/5] Installing WireGuard and Python dependencies..."
apt-get install -y --no-install-recommends \
  wireguard \
  wireguard-tools \
  qrencode \
  iptables \
  ca-certificates \
  curl \
  python3 \
  python3-flask \
  python3-qrcode \
  python3-pil

python3 -c "import flask, qrcode, PIL"

echo "[3/5] Configuring IP forwarding and initial ${WG_IFACE} setup..."
mkdir -p "${WG_DIR}" "${CLIENTS_DIR}"
cat >/etc/sysctl.d/99-wireguard-panel.conf <<'EOF'
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
EOF
sysctl --system >/dev/null

DEFAULT_IFACE="$(ip -4 route show default 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="dev") {print $(i+1); exit}}' || true)"

if [[ -z "${PANEL_HOST}" || "${PANEL_HOST}" == "auto" ]]; then
  PANEL_HOST="$(detect_panel_host)"
fi
echo "Panel bind host selected: ${PANEL_HOST}"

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

echo "[5/5] Installing and enabling systemd services and timer..."
if curl -fsSL "${SERVICE_URL}" -o "${SERVICE_PATH}.tmp" 2>/dev/null; then
  mv -f "${SERVICE_PATH}.tmp" "${SERVICE_PATH}"
  if [[ "${WG_IFACE}" != "wg0" ]]; then
    sed -i "s/wg-quick@wg0\.service/wg-quick@${WG_IFACE}.service/g" "${SERVICE_PATH}"
  fi
else
  rm -f "${SERVICE_PATH}.tmp"
  cat >"${SERVICE_PATH}" <<EOF
[Unit]
Description=WireGuard Web Management Panel
After=network-online.target wg-quick@${WG_IFACE}.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${WG_DIR}
Environment=PYTHONUNBUFFERED=1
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

mkdir -p "${OVERRIDE_DIR}"
cat >"${OVERRIDE_DIR}/env.conf" <<EOF
[Service]
Environment=PYTHONUNBUFFERED=1
Environment=WG_PANEL_HOST=${PANEL_HOST}
Environment=WG_PANEL_PORT=${PANEL_PORT}
EOF

if [[ -x "${STATUS_SCRIPT_PATH}" ]]; then
  cat >"${STATUS_SERVICE_PATH}" <<EOF
[Unit]
Description=Collect APT update and reboot status for WireGuard Panel

[Service]
Type=oneshot
ExecStart=${STATUS_SCRIPT_PATH}
EOF

  cat >"${STATUS_TIMER_PATH}" <<'EOF'
[Unit]
Description=Run WireGuard Panel update health check every 6 hours

[Timer]
OnBootSec=2min
OnUnitActiveSec=6h
Persistent=true

[Install]
WantedBy=timers.target
EOF

  chmod 644 "${STATUS_SERVICE_PATH}" "${STATUS_TIMER_PATH}"
else
  echo "WARNING: ${STATUS_SCRIPT_PATH} not found; skipping wg-update-status timer setup." >&2
fi

if [[ ! -s "${WG_DIR}/.panel_creds" ]]; then
  PANEL_USER="${PANEL_USER:-admin}"
  PANEL_PASS="${PANEL_PASS:-$(python3 -c 'import secrets; print(secrets.token_urlsafe(16))')}"
  (
    umask 077
    printf '%s\n%s\n' "${PANEL_USER}" "${PANEL_PASS}" > "${WG_DIR}/.panel_creds"
  )
  chown root:root "${WG_DIR}/.panel_creds"
  chmod 600 "${WG_DIR}/.panel_creds"
  echo "Created initial panel credentials in ${WG_DIR}/.panel_creds"
  echo "Username: ${PANEL_USER}"
  echo "Password: ${PANEL_PASS}"
fi

systemctl daemon-reload
systemctl enable --now "wg-quick@${WG_IFACE}.service"
systemctl enable wg-panel.service
systemctl restart wg-panel.service

if [[ -x "${STATUS_SCRIPT_PATH}" && -f "${STATUS_TIMER_PATH}" ]]; then
  systemctl enable --now wg-update-status.timer
  systemctl start wg-update-status.service || true
fi

sleep 3
if ! systemctl is-active --quiet wg-panel.service; then
  echo "ERROR: wg-panel.service failed to stay running. Recent logs:" >&2
  journalctl -u wg-panel.service -n 25 --no-pager >&2
  exit 1
fi

CHECK_HOST="${PANEL_HOST}"
[[ "${CHECK_HOST}" == "0.0.0.0" ]] && CHECK_HOST="127.0.0.1"
HTTP_CODE="$(curl -sS -o /dev/null -w '%{http_code}' -m 5 "http://${CHECK_HOST}:${PANEL_PORT}/" || true)"

echo "Installation completed."
echo "wg-quick@${WG_IFACE}: $(systemctl is-active "wg-quick@${WG_IFACE}.service" || true)"
echo "wg-panel: $(systemctl is-active wg-panel.service || true)"
echo "wg-update-status.timer: $(systemctl is-active wg-update-status.timer || true)"
echo "Panel bind host: ${PANEL_HOST}"
echo "Panel HTTP check (${CHECK_HOST}:${PANEL_PORT}): ${HTTP_CODE:-no-response}"
echo "Panel URL: http://${CHECK_HOST}:${PANEL_PORT}/"