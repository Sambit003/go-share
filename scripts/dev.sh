#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

USE_HTTPS=0
EXTRA_ARGS=()
for arg in "$@"; do
  if [ "$arg" = "--https" ]; then
    USE_HTTPS=1
  else
    EXTRA_ARGS+=("$arg")
  fi
done

if [ ! -d "web/node_modules" ]; then
  echo "Installing web dependencies..."
  (cd web && npm ci --no-audit --no-fund)
fi

API_PID=""
cleanup() {
  if [ -n "$API_PID" ] && kill -0 "$API_PID" 2>/dev/null; then
    echo ""
    echo "Stopping Go-Share API (PID $API_PID)..."
    kill "$API_PID" 2>/dev/null || true
    wait "$API_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

if [ "$USE_HTTPS" -eq 1 ]; then
  API_URL="${GOSHARE_API_URL:-https://127.0.0.1:8443}"
  echo "Starting Go-Share API ($API_URL, HTTPS auto-TLS) and Next.js HMR (http://127.0.0.1:3000)..."
  echo "Tip: Trust the local CA with 'go run ./cmd/server trust-ca' if Next.js proxy requests fail TLS verification."
  go run ./cmd/server serve --auto-init "${EXTRA_ARGS[@]}" &
else
  API_URL="${GOSHARE_API_URL:-http://127.0.0.1:8080}"
  echo "Starting Go-Share API ($API_URL) and Next.js HMR (http://127.0.0.1:3000)..."
  go run ./cmd/server serve --auto-init --insecure-http "${EXTRA_ARGS[@]}" &
fi
API_PID=$!

cd "$REPO_ROOT/web"
GOSHARE_API_URL="$API_URL" npm run dev
