#!/usr/bin/env bash
# Keyhold · start the HTTPS console
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

case "${1:-}" in
  "")
    ;;
  -h|--help)
    cat <<'EOF'
Usage: ./start.sh

Starts Keyhold on https://localhost:3443 (or PORT/HOST/APP_ORIGIN from the env).
If dependencies are missing, ./setup.sh runs once first. On every start the
HTTPS certificate is reused when still valid, or provisioned automatically
(the YubiKey PIV probe → mkcert fallback).

Press Ctrl+C to stop the server.
EOF
    exit 0
    ;;
  *)
    printf 'Unknown option: %s (try ./start.sh --help)\n' "$1" >&2
    exit 2
    ;;
esac

if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  printf '  \033[31m✗\033[0m Node.js 22+ and npm are required. Run ./setup.sh for details.\n' >&2
  exit 1
fi

# First run after cloning: bootstrap dependencies (and certificate if needed).
if [ ! -d node_modules ] \
  || [ ! -f node_modules/.package-lock.json ] \
  || [ package-lock.json -nt node_modules/.package-lock.json ]; then
  printf '  \033[36m→\033[0m Dependencies are not installed yet — running ./setup.sh first…\n'
  "$SCRIPT_DIR/setup.sh"
fi

exec npm start
