#!/usr/bin/env bash
# Odtworzenie panelu z backupu utworzonego przez backup.sh.
# UWAGA: zastępuje bieżącą bazę danych. Klucz master_key z kopii jest wymagany do odszyfrowania sekretów TOTP.
set -euo pipefail
umask 077
ARNET_HOME="${ARNET_HOME:-/opt/arnet}"
PASS_FILE="${ARNET_BACKUP_PASSFILE:-$ARNET_HOME/secrets/backup_passphrase}"
FILE="${1:-}"
[[ $EUID -eq 0 ]] || { echo "Uruchom jako root." >&2; exit 1; }
[[ -f "$FILE" ]] || { echo "Użycie: restore.sh /ścieżka/arnet-RRRRMMDD-HHMMSS.tar.enc  (ARNET_BACKUP_PASSFILE=plik_z_kluczem opcjonalnie)" >&2; exit 2; }
[[ -s "$PASS_FILE" ]] || { echo "Brak klucza backupu: $PASS_FILE" >&2; exit 1; }
dc() { docker compose --project-directory "$ARNET_HOME" -f "$ARNET_HOME/compose.yaml" --env-file "$ARNET_HOME/.env" "$@"; }

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
openssl enc -d -aes-256-cbc -pbkdf2 -iter 300000 -pass "file:$PASS_FILE" -in "$FILE" | tar -C "$WORK" -xf -
(cd "$WORK" && sha256sum -c --quiet SHA256SUMS) || { echo "Suma kontrolna zrzutu niezgodna" >&2; exit 1; }
echo "Kopia z wersji: $(cat "$WORK/VERSION" 2>/dev/null || echo ?)"

echo
echo "To ZASTĄPI bieżącą bazę panelu danymi z kopii: $(basename "$FILE")"
read -r -p "Wpisz PRZYWRÓĆ aby kontynuować: " ans
[[ "$ans" == "PRZYWRÓĆ" ]] || { echo "Przerwano."; exit 1; }

echo "[restore] zatrzymuję serwer…"
dc stop server
echo "[restore] odtwarzam bazę…"
dc exec -T db dropdb -U arnet_owner --if-exists --force arnet
dc exec -T db createdb -U arnet_owner -O arnet_owner arnet
dc exec -T db pg_restore -U arnet_owner -d arnet --no-owner --exit-on-error < "$WORK/arnet.dump"
dc exec -T db psql -v ON_ERROR_STOP=1 -U arnet_owner -d arnet -c "REVOKE ALL ON DATABASE arnet FROM PUBLIC; GRANT CONNECT ON DATABASE arnet TO arnet_app;"

if ! cmp -s "$WORK/secrets/master_key" "$ARNET_HOME/secrets/master_key"; then
  echo "[restore] master_key z kopii różni się od bieżącego — przywracam klucz z kopii (wymagany dla TOTP)."
  cp -a "$ARNET_HOME/secrets/master_key" "$ARNET_HOME/secrets/master_key.before-restore.$(date +%s)"
  install -m 0400 -o 65532 -g 65532 "$WORK/secrets/master_key" "$ARNET_HOME/secrets/master_key"
fi

if [[ -f "$WORK/secrets/agent_ca.key" && -f "$WORK/pki/agent-ca.pem" ]] && ! cmp -s "$WORK/pki/agent-ca.pem" "$ARNET_HOME/pki/agent-ca.pem"; then
  echo "[restore] CA agentów z kopii różni się od bieżącej — przywracam (certyfikaty agentów z kopii pozostaną ważne)."
  [[ -f "$ARNET_HOME/pki/agent-ca.pem" ]] && cp -a "$ARNET_HOME/pki/agent-ca.pem" "$ARNET_HOME/pki/agent-ca.pem.before-restore.$(date +%s)"
  [[ -f "$ARNET_HOME/secrets/agent_ca.key" ]] && cp -a "$ARNET_HOME/secrets/agent_ca.key" "$ARNET_HOME/secrets/agent_ca.key.before-restore.$(date +%s)"
  install -m 0400 -o 65532 -g 65532 "$WORK/secrets/agent_ca.key" "$ARNET_HOME/secrets/agent_ca.key"
  install -m 0644 -o 0 -g 0 "$WORK/pki/agent-ca.pem" "$ARNET_HOME/pki/agent-ca.pem"
  dc restart caddy || true
fi

echo "[restore] uruchamiam serwer (migracje + nadanie uprawnień roli aplikacji)…"
dc up -d server
for i in $(seq 1 60); do
  [[ "$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q server)" 2>/dev/null)" == "healthy" ]] && break
  sleep 2
done
dc exec -T server /arnet-server audit verify
echo "[restore] OK. Sprawdź logowanie do panelu. Konfiguracja z kopii (.env, Caddyfile) jest w archiwum — nie została nadpisana."
