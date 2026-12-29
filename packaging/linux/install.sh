#!/usr/bin/env bash
set -euo pipefail

# Tanox CyberShield v3.0.0 — Linux Installer (offline, zero telemetry)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$(id -u)" -eq 0 ]; then
  INSTALL_DIR="/opt/tanox-cybershield"
  BIN_DIR="/usr/local/bin"
  SYSTEMD_DIR="/etc/systemd/system"
  DESKTOP_DIR="/usr/share/applications"
  MODE="system"
else
  INSTALL_DIR="${HOME}/.local/opt/tanox-cybershield"
  BIN_DIR="${HOME}/.local/bin"
  SYSTEMD_DIR="${HOME}/.config/systemd/user"
  DESKTOP_DIR="${HOME}/.local/share/applications"
  MODE="user"
fi

echo "=== Tanox CyberShield v3.0.0 — Installation Linux (${MODE}) ==="
mkdir -p "${INSTALL_DIR}" "${BIN_DIR}" "${DESKTOP_DIR}"

cp -f "${SCRIPT_DIR}/tanox-cybershield-svc" "${INSTALL_DIR}/"
cp -f "${SCRIPT_DIR}/TanoxCyberShield" "${INSTALL_DIR}/"
cp -f "${SCRIPT_DIR}/uninstall.sh" "${INSTALL_DIR}/"
cp -f "${SCRIPT_DIR}/logo.png" "${INSTALL_DIR}/"
rm -rf "${INSTALL_DIR}/rules"
cp -r "${SCRIPT_DIR}/rules" "${INSTALL_DIR}/rules"
chmod +x "${INSTALL_DIR}/tanox-cybershield-svc" "${INSTALL_DIR}/TanoxCyberShield" "${INSTALL_DIR}/uninstall.sh"

ln -sf "${INSTALL_DIR}/TanoxCyberShield" "${BIN_DIR}/tanox-cybershield"
ln -sf "${INSTALL_DIR}/tanox-cybershield-svc" "${BIN_DIR}/tanox-cybershield-svc"

cat > "${DESKTOP_DIR}/tanox-cybershield.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Tanox CyberShield
Comment=Antivirus hors ligne open source avec IA facultative
Exec=${INSTALL_DIR}/TanoxCyberShield
Icon=${INSTALL_DIR}/logo.png
Terminal=false
Categories=System;Security;
EOF

if command -v systemctl >/dev/null 2>&1; then
  mkdir -p "${SYSTEMD_DIR}"
  cat > "${SYSTEMD_DIR}/tanox-cybershield.service" <<EOF
[Unit]
Description=Tanox CyberShield Offline Antivirus Daemon
After=local-fs.target

[Service]
Type=simple
ExecStart=${INSTALL_DIR}/tanox-cybershield-svc --rules-dir ${INSTALL_DIR}/rules
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
EOF

  if [ "${MODE}" = "system" ]; then
    systemctl daemon-reload || true
    systemctl enable --now tanox-cybershield.service || true
  else
    systemctl --user daemon-reload || true
    systemctl --user enable --now tanox-cybershield.service || true
  fi
fi

echo "Installation terminée dans ${INSTALL_DIR}."
echo "Lancez 'tanox-cybershield' ou utilisez le menu Applications."
