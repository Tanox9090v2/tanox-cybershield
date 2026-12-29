#!/usr/bin/env bash
set -euo pipefail

# Tanox CyberShield — Clean macOS Uninstaller (0 leftovers)
APP_DEST="/Applications/Tanox CyberShield.app"
SUPPORT_DIR="${HOME}/Library/Application Support/TanoxCyberShield"
PLIST_PATH="${HOME}/Library/LaunchAgents/fr.tanox.cybershield.plist"

echo "=== Tanox CyberShield — Désinstallation macOS ==="

launchctl unload -w "${PLIST_PATH}" 2>/dev/null || true
rm -f "${PLIST_PATH}"
rm -f "/tmp/tanox-cybershield-svc.sock"
rm -rf "${APP_DEST}"
rm -rf "${SUPPORT_DIR}"

echo "Désinstallation complète terminée (0 reste)."
