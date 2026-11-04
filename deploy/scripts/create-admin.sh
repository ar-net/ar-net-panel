#!/usr/bin/env bash
# Tworzy dodatkowego administratora/operatora. Hasło jednorazowe wyświetlane raz.
# Użycie: sudo create-admin.sh email@firma.pl [admin|operator|readonly]
set -euo pipefail
EMAIL="${1:?Podaj e-mail}"; ROLE="${2:-admin}"
exec /usr/local/sbin/arnetctl admin create --email "$EMAIL" --role "$ROLE"
