#!/usr/bin/env bash
# Keyhold · one-command local setup
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

FORCE=0
for arg in "$@"; do
  case "$arg" in
    --force)
      FORCE=1
      ;;
    -h|--help)
      cat <<'EOF'
Usage: ./setup.sh [--force]

Prepares Keyhold on this machine:
  1. Checks Node.js (22+), npm, mkcert and optional ykman.
  2. Installs Node.js dependencies when needed.
  3. Probes the security key read-only and provisions the HTTPS certificate
     (imported cert if configured, otherwise the mkcert fallback).
  4. Warns if certificates, keys, account data or env files are tracked by git.

Options:
  --force    Re-issue the HTTPS certificate even if the current one is valid
  -h, --help Show this help

Environment:
  PORT, HOST, RP_ID, APP_ORIGIN, HTTPS_HOSTS, CERT_DIR, DATA_DIR,
  IMPORT_CERT_PATH, IMPORT_KEY_PATH, IMPORT_SOURCE, HSTS_MAX_AGE
  See README.md#configuration for details.
EOF
      exit 0
      ;;
    *)
      printf 'Unknown option: %s (try ./setup.sh --help)\n' "$arg" >&2
      exit 2
      ;;
  esac
done

info() { printf '  \033[36m→\033[0m %s\n' "$*"; }
ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
fail() { printf '  \033[31m✗\033[0m %s\n' "$*" >&2; exit 1; }

printf '\n\033[1mKeyhold · Christmas edition setup\033[0m\n'

# --- 1. Prerequisites -------------------------------------------------------
NODE_MAJOR="$(node -p "Number(process.versions.node.split('.')[0])" 2>/dev/null || echo 0)"
if ! command -v node >/dev/null 2>&1 || [ "$NODE_MAJOR" -lt 22 ]; then
  fail "Node.js 22+ is required (found: $(node --version 2>/dev/null || echo 'not installed'))."
fi
if ! command -v npm >/dev/null 2>&1; then
  fail "npm is required (it ships with Node.js)."
fi
ok "Node.js $(node --version) and npm $(npm --version)"

if command -v ykman >/dev/null 2>&1; then
  ok "ykman found — the hardware panel can inspect connected security keys"
else
  warn "ykman not found — hardware probes will be skipped (optional; sign-in still works)"
fi

if [ -n "${IMPORT_CERT_PATH:-}" ] && [ -n "${IMPORT_KEY_PATH:-}" ]; then
  info "Imported certificate configured — mkcert is not required for this setup"
elif command -v mkcert >/dev/null 2>&1; then
  ok "mkcert found"
else
  fail "mkcert is required for local HTTPS. Install it (https://github.com/FiloSottile/mkcert) or set IMPORT_CERT_PATH and IMPORT_KEY_PATH, then re-run ./setup.sh."
fi

# --- 2. Dependencies --------------------------------------------------------
if [ ! -d node_modules ] \
  || [ ! -f node_modules/.package-lock.json ] \
  || [ package-lock.json -nt node_modules/.package-lock.json ]; then
  info "Installing Node.js dependencies (this can take a moment)…"
  if [ -f package-lock.json ]; then
    npm ci --include=dev --no-audit --no-fund
  else
    npm install --include=dev --no-audit --no-fund
  fi
  ok "Dependencies installed"
else
  ok "Dependencies already installed"
fi

# --- 3. Security key probe + HTTPS certificate -----------------------------
info "Probing the security key (read-only) and provisioning HTTPS…"
if [ "$FORCE" -eq 1 ]; then
  node scripts/setup-https.mjs --force
else
  node scripts/setup-https.mjs
fi
ok "HTTPS provisioning finished"

# --- 4. Git safety check ----------------------------------------------------
if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  leak="$(git ls-files 2>/dev/null | grep -E '(^|/)(certs|data|node_modules)/|(^|/)\.env($|\.)|\.(key|pem|crt|p12|pfx|jks)$' || true)"
  if [ -n "$leak" ]; then
    warn "Sensitive-looking files are tracked by git:"
    printf '%s\n' "$leak" | sed 's/^/      /'
    warn "Remove them from the index (git rm --cached <file>), rotate anything exposed, and see docs/PUSHING_TO_GIT.md before pushing."
  else
    ok "Git safety check: no certs, keys, account data or env files tracked"
  fi
else
  info "Not a git repository yet — skipping tracked-file check"
fi

printf '\n\033[32m✓ Keyhold is set up.\033[0m\n'
info "Start it with:  ./start.sh"
info "Then open:      https://localhost:${PORT:-3443}"
info "Git-safe guide: docs/PUSHING_TO_GIT.md"
printf '\n'
