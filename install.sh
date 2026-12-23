#!/usr/bin/env bash
set -euo pipefail

REPO_RAW_BASE="https://raw.githubusercontent.com/eslamifar/linuxWireguardPanel/main"
PANEL_URL="${WG_PANEL_URL:-${REPO_RAW_BASE}/wg-panel.py}"
WG_DIR="/etc/wireguard"
PANEL_PATH="${WG_DIR}/wg-panel.py"
SERVICE_PATH="/etc/systemd/system/wg-panel.service"
WG_IFACE="${WG_IFACE:-wg0}"
WG_SUBNET_PREFIX="${WG_SUBNET_PREFIX:-10.10.0}"
WG_PORT="${WG_PORT:-51820}"
PANEL_HOST="${PANEL_HOST:-0.0.0.0}"
PANEL_PORT="${PANEL_PORT:-8080}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "لطفاً اسکریپت را با root یا sudo اجرا کنید." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

echo "[1/5] به‌روزرسانی کامل اوبونتو..."
apt-get update -y
apt-get dist-upgrade -y
apt-get autoremove -y

echo "[2/5] نصب بسته‌های مورد نیاز WireGuard و Python/Flask..."
apt-get install -y --no-install-recommends \
  wireguard \
  wireguard-tools \
  qrencode \
  iptables \
  ca-certificates \
  curl \
  python3 \
  python3-flask

echo "[3/5] تنظیم IP forwarding و کانفیگ اولیه ${WG_IFACE}..."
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

echo "[4/5] دانلود wg-panel.py از GitHub..."
if [[ -f "${PANEL_PATH}" ]]; then
  cp -a "${PANEL_PATH}" "/root/wg-panel.py.bak.$(date +%F_%H%M%S)"
fi
curl -fsSL "${PANEL_URL}" -o "${PANEL_PATH}.tmp"
python3 -m py_compile "${PANEL_PATH}.tmp"
mv -f "${PANEL_PATH}.tmp" "${PANEL_PATH}"
chmod 600 "${PANEL_PATH}"

echo "[5/5] ساخت و فعال‌سازی سرویس systemd برای پانل و WireGuard..."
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
RestartSec=3
User=root

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now "wg-quick@${WG_IFACE}.service"
systemctl enable --now wg-panel.service

echo "نصب با موفقیت انجام شد."
echo "وضعیت سرویس‌ها:"
systemctl is-active "wg-quick@${WG_IFACE}.service" wg-panel.service || true
SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo "آدرس دسترسی احتمالی: http://${SERVER_IP:-<IP-SERVER>}:${PANEL_PORT}/"