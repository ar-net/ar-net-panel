#!/usr/bin/env bash
# Keep public docs HTML in sync with docs/*.md after feature ships.
# Usage: ./scripts/render-public-docs.sh
# Today HTML is maintained alongside CHANGELOG.md / PRODUKT.md — edit both when shipping.
# Print-to-PDF: open /dokumentacja → „Pobierz PDF” (browser print).
set -euo pipefail
cd "$(dirname "$0")/.."
test -f docs/CHANGELOG.md
test -f docs/PRODUKT.md
test -f src/server/web/static/dokumentacja.html
test -f src/server/web/static/changelog.html
echo "OK: public docs sources present. Update docs/CHANGELOG.md + static HTML on every feature ship."
