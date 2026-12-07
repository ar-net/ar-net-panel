#!/usr/bin/env bash
# Post-deploy assert: password hashes must not change during update/restart.
# Usage:
#   BEFORE=$(./tools/assert-password-hashes-stable.sh snapshot)
#   # ... deploy / restart ...
#   ./tools/assert-password-hashes-stable.sh check "$BEFORE"
set -euo pipefail
ARNET_HOME="${ARNET_HOME:-/opt/arnet}"
dc() { docker compose --project-directory "$ARNET_HOME" -f "$ARNET_HOME/compose.yaml" --env-file "$ARNET_HOME/.env" "$@"; }

snapshot() {
  dc exec -T db psql -U arnet_owner -d arnet -At -v ON_ERROR_STOP=1 -c \
    "SELECT email || '=' || md5(password_hash) FROM users ORDER BY email;"
}

cmd="${1:-}"
case "$cmd" in
  snapshot)
    snapshot
    ;;
  check)
    before="${2:-}"
    [[ -n "$before" ]] || { echo "usage: $0 check '<snapshot>'" >&2; exit 2; }
    after="$(snapshot)"
    if [[ "$(printf '%s\n' "$before" | sed '/^$/d')" != "$(printf '%s\n' "$after" | sed '/^$/d')" ]]; then
      echo "FAIL: password hashes changed during deploy/restart (post-deploy must NOT touch password hashes)" >&2
      echo "BEFORE:" >&2
      printf '%s\n' "$before" >&2
      echo "AFTER:" >&2
      printf '%s\n' "$after" >&2
      exit 1
    fi
    echo "OK: password hashes unchanged ($(printf '%s\n' "$after" | grep -c . || true) users)"
    ;;
  *)
    echo "usage: $0 snapshot | check '<snapshot>'" >&2
    exit 2
    ;;
esac
