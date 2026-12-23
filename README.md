# linuxWireguardPanel

A lightweight Flask-based web management panel for WireGuard VPN on Ubuntu servers, paired with an automated bootstrap script (`install.sh`) and a `systemd` service definition (`wg-panel.service`).

## Features

- WireGuard tunnel bootstrap (`wg0`) with IP forwarding and NAT masquerade rules
- Web management panel (`wg-panel.py`) running under `systemd` (`wg-panel.service`)
- QR code generation support (`python3-qrcode`, `python3-pil`, `qrencode`)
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

## Optional Environment Variables

You can override defaults when running `install.sh`:

| Variable | Default | Description |
| --- | --- | --- |
| `WG_IFACE` | `wg0` | WireGuard interface name |
| `WG_SUBNET_PREFIX` | `10.10.0` | First three octets of the VPN `/24` subnet |
| `WG_PORT` | `51820` | WireGuard UDP listen port |
| `PANEL_HOST` | `0.0.0.0` | Bind address for the web panel |
| `PANEL_PORT` | `8080` | TCP port for the web panel |
| `PANEL_USER` | `admin` | Initial web panel username (requires credential bootstrap in `install.sh`) |
| `PANEL_PASS` | random | Initial web panel password (requires credential bootstrap in `install.sh`) |

Example:

```bash
sudo PANEL_HOST=192.168.50.54 PANEL_PORT=8080 bash /tmp/install-wg-panel.sh
```

## Initial Credentials

The web panel reads its login credentials from `/etc/wireguard/.panel_creds` (`0600`, two lines: username on line 1, password on line 2).

If `/etc/wireguard/.panel_creds` does not exist yet on a fresh server, create it and restart the service:

```bash
sudo bash -c 'umask 077; python3 -c "import secrets; print(\"admin\"); print(secrets.token_urlsafe(16))" > /etc/wireguard/.panel_creds'
sudo chmod 600 /etc/wireguard/.panel_creds
sudo cat /etc/wireguard/.panel_creds
sudo systemctl restart wg-panel.service
```

## Verification

```bash
systemctl status wg-quick@wg0.service wg-panel.service --no-pager
curl -sI [http://127.0.0.1:8080/](http://127.0.0.1:8080/) | head -n 5
```

If you set `PANEL_HOST` to a specific interface IP (for example `192.168.50.54`), use that IP instead of `127.0.0.1` in the `curl` check.

If `wg-panel.service` fails to start, inspect its logs:

```bash
journalctl -u wg-panel.service -n 30 --no-pager
```

## Repository Layout

- `wg-panel.py`: Flask management application
- `wg-panel.service`: `systemd` unit file for the web panel
- `wg-update-status.sh`: Helper script downloaded to `/usr/local/bin/wg-update-status.sh` for system update status reporting
- `install.sh`: Automated Ubuntu update, WireGuard/dependency installation, panel download, and `systemd` service setup
- `README.md`: Documentation
- `LICENSE`: MIT license

## Security Notes

- Do not commit `server_private.key`, `wg0.conf`, `.panel_creds`, `.panel_session_key`, or `peer-notes.json`.
- Restrict access to the panel port (`8080` by default) using firewall rules (e.g., `ufw`), VPN access, or a reverse proxy.
