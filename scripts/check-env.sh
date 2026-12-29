#!/usr/bin/env bash
set -euo pipefail

# Strictly read-only development environment doctor for Onigiri.
# Performs zero writes, installs, or state mutations.

FAILURES=0

ok() {
  printf '[OK]   %s\n' "$1"
}

warn() {
  printf '[WARN] %s\n' "$1"
}

fail() {
  printf '[FAIL] %s\n' "$1"
  FAILURES=$((FAILURES + 1))
}

check_cmd() {
  local name="$1"
  shift
  if command -v "${name}" >/dev/null 2>&1; then
    local raw out
    if raw="$("$@" 2>&1)"; then
      out="${raw%%$'\n'*}"
      ok "${name}: ${out}"
    else
      fail "${name}: found at $(command -v "${name}") but version check failed"
    fi
  else
    fail "${name}: not found in PATH"
  fi
}

echo "=== Onigiri Environment Doctor ==="
echo "Host: $(uname -s) $(uname -m)"

# 1. Rust toolchain
check_cmd rustc rustc --version
check_cmd cargo cargo --version
check_cmd rustfmt rustfmt --version
if command -v cargo >/dev/null 2>&1 && clippy_raw="$(cargo clippy --version 2>&1)"; then
  ok "clippy: ${clippy_raw%%$'\n'*}"
else
  fail "clippy: 'cargo clippy' is unavailable (run 'rustup component add clippy')"
fi

# 2. Node.js (>= 22) & pnpm
if command -v node >/dev/null 2>&1; then
  node_ver="$(node --version)"
  node_major="${node_ver#v}"
  node_major="${node_major%%.*}"
  if [[ "${node_major}" =~ ^[0-9]+$ ]] && (( node_major >= 22 )); then
    ok "node: ${node_ver} (>= 22)"
  else
    fail "node: ${node_ver} (requires Node.js >= 22)"
  fi
else
  fail "node: not found in PATH"
fi

check_cmd pnpm pnpm --version

# 3. VCS / GitHub CLI
check_cmd git git --version
if command -v gh >/dev/null 2>&1; then
  if gh_raw="$(gh --version 2>&1)"; then
    ok "gh: ${gh_raw%%$'\n'*}"
  else
    warn "gh: found at $(command -v gh) but version check failed"
  fi
else
  warn "gh: GitHub CLI not found (optional for local builds; required for GitHub CLI workflows)"
fi

# 4. Linux Tauri v2 native dependencies
if [[ "$(uname -s)" == "Linux" ]]; then
  check_cmd cc cc --version
  check_cmd pkg-config pkg-config --version
  check_cmd patchelf patchelf --version

  if command -v pkg-config >/dev/null 2>&1; then
    for mod in \
      webkit2gtk-4.1 \
      gtk+-3.0 \
      ayatana-appindicator3-0.1 \
      librsvg-2.0 \
      openssl \
      libsoup-3.0 \
      javascriptcoregtk-4.1 \
      dbus-1; do
      if ver="$(pkg-config --modversion "${mod}" 2>/dev/null)"; then
        ok "pkg-config(${mod}): ${ver}"
      else
        fail "pkg-config(${mod}): missing"
      fi
    done
  fi

  if [[ -f /usr/include/xdo.h ]]; then
    ok "libxdo-dev: headers present (/usr/include/xdo.h)"
  elif command -v dpkg >/dev/null 2>&1 && dpkg -s libxdo-dev >/dev/null 2>&1; then
    ok "libxdo-dev: package installed (dpkg: libxdo-dev)"
  else
    fail "libxdo-dev: missing (/usr/include/xdo.h not found)"
  fi
fi

# 5. Disk space check (warn < 5 GiB, fail < 1 GiB)
if avail_kb="$(df -Pk . | awk 'NR==2 {print $4}')" && [[ "${avail_kb}" =~ ^[0-9]+$ ]]; then
  avail_mib=$((avail_kb / 1024))
  avail_gib=$((avail_mib / 1024))
  if (( avail_mib < 1024 )); then
    fail "disk: only ${avail_mib} MiB available in $(pwd) (< 1 GiB minimum)"
  elif (( avail_mib < 5120 )); then
    warn "disk: ${avail_mib} MiB (~${avail_gib} GiB) available in $(pwd) (< 5 GiB recommended)"
  else
    ok "disk: ${avail_gib} GiB (${avail_mib} MiB) available"
  fi
else
  warn "disk: could not determine available space via df -Pk"
fi

# 6. Informational runtime diagnostics (non-fatal)
if [[ "$(uname -s)" == "Linux" ]]; then
  if [[ -n "${DISPLAY:-}" ]]; then
    ok "display: DISPLAY=${DISPLAY}"
  else
    warn "display: DISPLAY is unset (GUI/headed browser runs require Xvfb or a desktop session)"
  fi

  if [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]]; then
    ok "dbus-session: DBUS_SESSION_BUS_ADDRESS is set"
  else
    warn "dbus-session: DBUS_SESSION_BUS_ADDRESS is unset (headless Linux uses FileDekStorage file_fallback automatically)"
  fi

  if [[ -n "${PLAYWRIGHT_BROWSERS_PATH:-}" ]]; then
    ok "playwright: PLAYWRIGHT_BROWSERS_PATH=${PLAYWRIGHT_BROWSERS_PATH}"
  else
    warn "playwright: PLAYWRIGHT_BROWSERS_PATH is unset"
  fi
fi

echo "=== Summary: ${FAILURES} failure(s) ==="
if (( FAILURES > 0 )); then
  echo "Remediation: Run ./scripts/setup-linux-dev.sh on Ubuntu/Debian to install missing Tauri v2 system libraries." >&2
  exit 1
fi
