# linuxWireguardPanel

A lightweight Flask-based web management panel for WireGuard VPN on Ubuntu servers, paired with an automated bootstrap script (`install.sh`) and a `systemd` service definition (`wg-panel.service`).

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
```

## Repository Layout

- `wg-panel.py`: Flask management application
- `wg-panel.service`: `systemd` unit file for the web panel
- `install.sh`: Automated Ubuntu update, WireGuard/dependency installation, panel download, and `systemd` service setup
- `README.md`: Documentation
- `LICENSE`: MIT license

> `wg-update-status.sh` is optional; if present in the repository or added later, `install.sh` downloads it to `/usr/local/bin/wg-update-status.sh`.

## Security Notes

- Do not commit `server_private.key`, `wg0.conf`, `.panel_creds`, `.panel_session_key`, or `peer-notes.json`.
- Restrict access to the panel port (`8080` by default) using firewall rules, VPN access, or a reverse proxy.
