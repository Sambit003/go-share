#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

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

echo "Starting Go-Share API (http://127.0.0.1:8080) and Next.js HMR (http://127.0.0.1:3000)..."
go run ./cmd/server serve --auto-init "$@" &
API_PID=$!

cd "$REPO_ROOT/web"
GOSHARE_API_URL="${GOSHARE_API_URL:-http://127.0.0.1:8080}" npm run dev
