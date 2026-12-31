#!/usr/bin/env bash
set -euo pipefail

# Tanox CyberShield v3.0.1 — macOS Installer (.app + LaunchAgent, 100% offline)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DEST="/Applications/Tanox CyberShield.app"
SUPPORT_DIR="${HOME}/Library/Application Support/TanoxCyberShield"
LAUNCH_AGENTS="${HOME}/Library/LaunchAgents"
PLIST_PATH="${LAUNCH_AGENTS}/fr.tanox.cybershield.plist"

echo "=== Tanox CyberShield v3.0.1 — Installation macOS ==="
mkdir -p "${SUPPORT_DIR}" "${LAUNCH_AGENTS}"

rm -rf "${APP_DEST}"
cp -R "${SCRIPT_DIR}/Tanox CyberShield.app" "${APP_DEST}"
cp -f "${SCRIPT_DIR}/tanox-cybershield-svc" "${SUPPORT_DIR}/tanox-cybershield-svc"
cp -f "${SCRIPT_DIR}/uninstall.sh" "${SUPPORT_DIR}/uninstall.sh"
rm -rf "${SUPPORT_DIR}/rules"
cp -R "${SCRIPT_DIR}/rules" "${SUPPORT_DIR}/rules"
chmod +x "${SUPPORT_DIR}/tanox-cybershield-svc" "${SUPPORT_DIR}/uninstall.sh"

cat > "${PLIST_PATH}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>fr.tanox.cybershield</string>
  <key>ProgramArguments</key>
  <array>
    <string>${SUPPORT_DIR}/tanox-cybershield-svc</string>
    <string>--rules-dir</string>
    <string>${SUPPORT_DIR}/rules</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
EOF

launchctl unload "${PLIST_PATH}" 2>/dev/null || true
launchctl load -w "${PLIST_PATH}" || true

echo "Installation terminée : ${APP_DEST}"
echo "Service d'arrière-plan actif (LaunchAgent fr.tanox.cybershield)."
