#!/usr/bin/env bash
set -euo pipefail

reboot_required=false
reboot_pkgs=""
if [ -f /var/run/reboot-required ]; then
  reboot_required=true
  reboot_pkgs=$(tr '\n' ', ' < /var/run/reboot-required.pkgs 2>/dev/null | sed 's/, $//' || true)
fi

updates_count=0
security_count=0
if [ -x /usr/lib/update-notifier/apt-check ]; then
  # خروجی apt-check روی stderr است: "updates;security"
  out=$(/usr/lib/update-notifier/apt-check 2>&1 || true)
  updates_count=$(echo "$out" | cut -d';' -f1 | tr -dc '0-9')
  security_count=$(echo "$out" | cut -d';' -f2 | tr -dc '0-9')
  updates_count=${updates_count:-0}
  security_count=${security_count:-0}
fi

checked_at=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

cat <<JSON > /run/wg-panel-health.json.tmp
{
  "checked_at": "${checked_at}",
  "updates_count": ${updates_count},
  "security_count": ${security_count},
  "reboot_required": ${reboot_required},
  "reboot_pkgs": "${reboot_pkgs}"
}
JSON
mv /run/wg-panel-health.json.tmp /run/wg-panel-health.json
chmod 644 /run/wg-panel-health.json
