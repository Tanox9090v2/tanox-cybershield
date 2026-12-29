#!/usr/bin/env bash
set -euo pipefail

# Tanox CyberShield — Clean Linux Uninstaller (0 leftovers)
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

echo "=== Tanox CyberShield — Désinstallation Linux (${MODE}) ==="

if command -v systemctl >/dev/null 2>&1; then
  if [ "${MODE}" = "system" ]; then
    systemctl disable --now tanox-cybershield.service 2>/dev/null || true
    rm -f "${SYSTEMD_DIR}/tanox-cybershield.service"
    systemctl daemon-reload || true
  else
    systemctl --user disable --now tanox-cybershield.service 2>/dev/null || true
    rm -f "${SYSTEMD_DIR}/tanox-cybershield.service"
    systemctl --user daemon-reload || true
  fi
fi

rm -f "${BIN_DIR}/tanox-cybershield" "${BIN_DIR}/tanox-cybershield-svc"
rm -f "${DESKTOP_DIR}/tanox-cybershield.desktop"
rm -f "/tmp/tanox-cybershield-svc.sock"
rm -rf "${INSTALL_DIR}"

echo "Désinstallation complète terminée (0 reste)."
