#!/usr/bin/env bash
set -euo pipefail

# Idempotent Ubuntu 24.04 (Noble) / Debian development dependency installer for Tauri v2 + Rust workspace.
# NOTE: Deliberately omits `libfuse2` (removed on Ubuntu 24.04 Noble; replaced by `libfuse2t64` for AppImage only).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "[ERROR] scripts/setup-linux-dev.sh is intended for Linux (Ubuntu/Debian) hosts only." >&2
  exit 1
fi

if [[ ! -r /etc/os-release ]]; then
  echo "[ERROR] Cannot read /etc/os-release to detect Linux distribution." >&2
  exit 1
fi

# shellcheck disable=SC1091
source /etc/os-release

DISTRO_ID="${ID:-unknown}"
DISTRO_LIKE="${ID_LIKE:-}"
if [[ "${DISTRO_ID}" != "ubuntu" && "${DISTRO_ID}" != "debian" && "${DISTRO_LIKE}" != *"ubuntu"* && "${DISTRO_LIKE}" != *"debian"* ]]; then
  echo "[ERROR] Unsupported Linux distribution: ID=${DISTRO_ID} ID_LIKE=${DISTRO_LIKE}." >&2
  echo "        Please install Tauri v2 Linux system libraries (webkit2gtk-4.1, gtk3, ayatana-appindicator3, librsvg2, libxdo, libsoup3, openssl, patchelf, dbus) using your distribution's package manager." >&2
  exit 1
fi

SUDO=""
if [[ "${EUID}" -ne 0 ]]; then
  if ! command -v sudo >/dev/null 2>&1; then
    echo "[ERROR] Root privileges or 'sudo' are required to install apt packages." >&2
    exit 1
  fi
  SUDO="sudo"
fi

PACKAGES=(
  libwebkit2gtk-4.1-dev
  libgtk-3-dev
  libayatana-appindicator3-dev
  librsvg2-dev
  libxdo-dev
  libsoup-3.0-dev
  libjavascriptcoregtk-4.1-dev
  patchelf
  libdbus-1-dev
  build-essential
  pkg-config
  libssl-dev
  curl
  wget
  file
)

echo "[INFO] Detected ${PRETTY_NAME:-${DISTRO_ID}}. Updating apt metadata..."
${SUDO} env DEBIAN_FRONTEND=noninteractive apt-get update

echo "[INFO] Installing Tauri v2 & Rust native build dependencies (${#PACKAGES[@]} packages)..."
${SUDO} env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${PACKAGES[@]}"

echo "[INFO] Running post-install environment verification..."
if [[ -x "${SCRIPT_DIR}/check-env.sh" ]]; then
  "${SCRIPT_DIR}/check-env.sh"
else
  for mod in webkit2gtk-4.1 gtk+-3.0 ayatana-appindicator3-0.1 librsvg-2.0 openssl libsoup-3.0 javascriptcoregtk-4.1 dbus-1; do
    ver="$(pkg-config --modversion "${mod}")"
    echo "[OK] pkg-config ${mod} ${ver}"
  done
  command -v patchelf >/dev/null
  echo "[OK] patchelf $(patchelf --version)"
fi
