#!/usr/bin/env bash
# Verify Ar-Net panel SPA routes + Go packages after frontend/backend changes.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "== node syntax =="
node --check src/server/web/static/app.js

echo "== SPA NAV route smoke =="
node src/server/web/static/route-smoke.mjs

echo "== go build =="
( cd src/server && go build ./... )

echo "== go test (reports + api) =="
( cd src/server && go test ./internal/reports/ ./internal/api/ -count=1 -timeout 180s )

echo "== report kinds catalog =="
( cd src/server && go test ./internal/reports/ -run 'TestValidKind|TestAllowedKindsCatalog' -count=1 )

echo "OK — panel function verification passed."
