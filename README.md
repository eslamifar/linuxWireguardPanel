# linuxWireguardPanel

A lightweight Flask-based web management panel for WireGuard VPN on Ubuntu servers, paired with an automated bootstrap script (`install.sh`).

## Features

- WireGuard tunnel bootstrap (`wg0`) with IP forwarding and NAT masquerade rules
- Web management panel (`wg-panel.py`) running under `systemd` (`wg-panel.service`)
- Light/dark theme toggle with `localStorage` persistence
- Sortable peer table with tabular numeric alignment
- Server-side peer notes persistence (`/etc/wireguard/peer-notes.json`, `0600`) with CSRF-protected AJAX updates
- System health status banner with automatic polling and on-demand AJAX refresh

## Quick Install (Ubuntu)

```bash
curl -fsSL [https://raw.githubusercontent.com/eslamifar/linuxWireguardPanel/main/install.sh](https://raw.githubusercontent.com/eslamifar/linuxWireguardPanel/main/install.sh) -o /tmp/install-wg-panel.sh
chmod +x /tmp/install-wg-panel.sh
sudo bash /tmp/install-wg-panel.sh
