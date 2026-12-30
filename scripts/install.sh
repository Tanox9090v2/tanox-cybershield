#!/usr/bin/env bash
set -euo pipefail

# Tanox CyberShield — Cross-platform curl installer for Linux & macOS
# Downloads the official GitHub Release, verifies SHA-256, and runs the local installer.
# Zero telemetry, 100% open source.

REPO="Tanox9090v2/tanox-cybershield"
VERSION="${TANOX_VERSION:-latest}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}" in
  Linux)
    case "${ARCH}" in
      x86_64|amd64)
        ASSET="TanoxCyberShield-Linux-x64.tar.gz"
        ;;
      aarch64|arm64)
        ASSET="TanoxCyberShield-Linux-arm64.tar.gz"
        ;;
      *)
        echo "[Erreur] Architecture Linux non prise en charge : ${ARCH}" >&2
        exit 1
        ;;
    esac
    ;;
  Darwin)
    case "${ARCH}" in
      arm64)
        ASSET="TanoxCyberShield-macOS-arm64.tar.gz"
        ;;
      x86_64)
        ASSET="TanoxCyberShield-macOS-x64.tar.gz"
        ;;
      *)
        echo "[Erreur] Architecture macOS non prise en charge : ${ARCH}" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "[Erreur] Système non pris en charge par install.sh : ${OS}. Sous Windows, utilisez install.ps1." >&2
    exit 1
    ;;
esac

if [ "${VERSION}" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "=== Tanox CyberShield — Téléchargement (${OS}/${ARCH}) ==="
echo "Archive : ${ASSET}"

curl -fsSL --proto '=https' --tlsv1.2 "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL --proto '=https' --tlsv1.2 "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v f="${ASSET}" '$2 == f { print $1; exit }' "${TMP_DIR}/SHA256SUMS.txt")"
if [ -z "${EXPECTED_SHA}" ]; then
  echo "[Erreur] Empreinte SHA-256 introuvable pour ${ASSET} dans SHA256SUMS.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{ print $1 }')"
else
  echo "[Erreur] Aucun outil sha256sum / shasum disponible pour vérifier l'intégrité." >&2
  exit 1
fi

if [ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]; then
  echo "[ERREUR CRITIQUE] Empreinte SHA-256 invalide !" >&2
  echo "  Attendue : ${EXPECTED_SHA}" >&2
  echo "  Obtenue  : ${ACTUAL_SHA}" >&2
  exit 1
fi

echo "[OK] Empreinte SHA-256 vérifiée : ${ACTUAL_SHA}"

tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}"
bash "${TMP_DIR}/TanoxCyberShield/install.sh"
