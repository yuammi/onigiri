#!/usr/bin/env bash
# Unified, tiered verification entrypoint for local development and CI.
# Usage:
#   bash scripts/verify.sh hygiene
#   bash scripts/verify.sh rust-fast
#   bash scripts/verify.sh rust
#   bash scripts/verify.sh ui
#   bash scripts/verify.sh e2e-ui [pytest args...]
#   bash scripts/verify.sh all
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [[ ! -f "brand.toml" || ! -f "Cargo.toml" ]]; then
  echo "error: scripts/verify.sh must run inside the Onigiri repository (got: $PWD)" >&2
  exit 2
fi

run_hygiene() {
  python3 scripts/check-release.py
  echo "==> hygiene: forbidden tracked files"
  local forbidden
  forbidden="$(git ls-files -- \
    .agents '.agents/**' '**/.agents' '**/.agents/**' \
    vault.key '**/vault.key' vault.meta.json '**/vault.meta.json' \
    portable.flag '**/portable.flag' \
    '*.pem' '*.key' '*.p12' '*.pfx' '*.bundle' '*.sqlite*' '.env*' '**/.env*' \
    '*.onp' '*.onb' '*.cfmp' '*.db' '*.db-wal' '*.db-shm' '*.mmdb' \
    PROJECT.md '**/PROJECT.md' TEST_INFRA.md '**/TEST_INFRA.md' TEST_READY.md '**/TEST_READY.md')"
  if [[ -n "$forbidden" ]]; then
    echo "::error::Forbidden local-only or sensitive files are tracked in git:" >&2
    echo "$forbidden" >&2
    exit 1
  fi

  echo "==> hygiene: CSS color interpolation and Tailwind palette guards"
  local oklch_hits
  oklch_hits="$(grep -rniE --exclude='*.test.*' '(^|[^[:alnum:]_])in[[:space:]]+oklch([^[:alnum:]_]|$)' apps/desktop/src || true)"
  if [[ -n "$oklch_hits" ]]; then
    echo "::error::Forbidden 'in oklch' color interpolation found in apps/desktop/src (use 'in oklab' instead; Chromium bug 565837690):" >&2
    echo "$oklch_hits" >&2
    exit 1
  fi

  local tw_palette_hits
  tw_palette_hits="$(grep -rnE --include='*.ts' --include='*.tsx' --include='*.css' --exclude='*.test.*' \
    '(^|[^[:alnum:]-])(bg|text|border(-[trblxyse])?|ring(-offset)?|outline|fill|stroke|from|via|to|divide|accent|caret|decoration|shadow|placeholder)-(slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)-[0-9]{2,3}([^[:alnum:]-]|$)' \
    apps/desktop/src || true)"
  if [[ -n "$tw_palette_hits" ]]; then
    echo "::error::Hardcoded Tailwind palette color classes found in apps/desktop/src (use semantic theme CSS vars instead):" >&2
    echo "$tw_palette_hits" >&2
    exit 1
  fi
}

run_rust_fast() {
  echo "==> rust-fast: fmt + --lib check + --lib clippy"
  cargo fmt --all -- --check
  cargo check --locked --workspace --lib
  cargo clippy --locked --workspace --lib -- -D warnings
}

run_rust() {
  run_rust_fast
  echo "==> rust: all-targets clippy + workspace tests + CLI/MCP binaries + bootstrap smoke"
  cargo clippy --locked --workspace --all-targets -- -D warnings
  cargo test --workspace --locked
  cargo build --locked --bin cfm-cli --bin onigiri-mcp
  PYTHONPATH=tests/e2e python3 - <<'PY'
import tempfile
import tomllib
from pathlib import Path
from harness.cli_client import CfmCliClient, resolve_cfm_cli_bin

expected = tomllib.loads(Path("brand.toml").read_text(encoding="utf-8"))["brand"]["app_id"]
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    client = CfmCliClient(resolve_cfm_cli_bin(), data_dir=root / "data", xdg_data_home=root / "xdg")
    actual = client.exec("get_app_bootstrap")["brand"]["app_id"]
    assert actual == expected, f"CLI bootstrap returned wrong brand: {actual!r} != {expected!r}"
print(f"CLI bootstrap smoke passed (app_id={expected})")
PY
}

run_ui() {
  echo "==> ui: typecheck + vitest + production build"
  pnpm --dir apps/desktop typecheck
  pnpm --dir apps/desktop test
  pnpm --dir apps/desktop build
}

run_e2e_ui() {
  echo "==> e2e-ui: build cfm-cli + desktop preview bundle + pytest"
  cargo build --locked --bin cfm-cli
  pnpm --dir apps/desktop build
  if [[ "$#" -gt 0 ]]; then
    python3 -m pytest -q --ui-mode=preview "$@" --tb=short
  else
    python3 -m pytest -q --ui-mode=preview tests/e2e/tier1/test_profile_editor_viewport.py --tb=short
  fi
}

cmd="${1:-}"
if [[ -z "$cmd" ]]; then
  echo "Usage: bash scripts/verify.sh {hygiene|rust-fast|rust|ui|e2e-ui [pytest args...]|all}" >&2
  exit 2
fi
shift || true

case "$cmd" in
  hygiene)   run_hygiene ;;
  rust-fast) run_rust_fast ;;
  rust)      run_rust ;;
  ui)        run_ui ;;
  e2e-ui)    run_e2e_ui "$@" ;;
  all)
    run_hygiene
    run_rust
    run_ui
    ;;
  *)
    echo "error: unknown mode '$cmd'" >&2
    echo "Usage: bash scripts/verify.sh {hygiene|rust-fast|rust|ui|e2e-ui [pytest args...]|all}" >&2
    exit 2
    ;;
esac
