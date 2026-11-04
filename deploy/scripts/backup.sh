#!/usr/bin/env bash
# Szyfrowany backup panelu: pg_dump (format custom) + konfiguracja i sekrety.
# Wynik: $ARNET_HOME/backups/arnet-<data>.tar.enc  (AES-256-CBC + PBKDF2, klucz: secrets/backup_passphrase)
set -euo pipefail
umask 077
ARNET_HOME="${ARNET_HOME:-/opt/arnet}"
KEEP_DAYS="${ARNET_BACKUP_KEEP_DAYS:-14}"
OUT_DIR="${ARNET_BACKUP_DIR:-$ARNET_HOME/backups}"
PASS_FILE="$ARNET_HOME/secrets/backup_passphrase"
[[ $EUID -eq 0 ]] || { echo "Uruchom jako root." >&2; exit 1; }
[[ -s "$PASS_FILE" ]] || { echo "Brak $PASS_FILE" >&2; exit 1; }
dc() { docker compose --project-directory "$ARNET_HOME" -f "$ARNET_HOME/compose.yaml" --env-file "$ARNET_HOME/.env" "$@"; }

TS="$(date +%Y%m%d-%H%M%S)"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT_DIR"

echo "[backup] pg_dump…"
dc exec -T db pg_dump -U arnet_owner -d arnet -Fc --no-acl > "$WORK/arnet.dump"
[[ -s "$WORK/arnet.dump" ]] || { echo "pusty zrzut bazy" >&2; exit 1; }
echo "[backup] weryfikacja łańcucha audytu…"
dc exec -T server /arnet-server audit verify > "$WORK/audit-verify.txt" 2>&1 || echo "UWAGA: audit verify zwrócił błąd (szczegóły w kopii)" >&2
cp -a "$ARNET_HOME/.env" "$ARNET_HOME/Caddyfile" "$ARNET_HOME/VERSION" "$WORK/"
mkdir -p "$WORK/secrets" "$WORK/pki" && cp -a "$ARNET_HOME/secrets/master_key" "$WORK/secrets/"
# F2: CA agentów — bez niej po odtworzeniu agenci musieliby rejestrować się ponownie
[[ -f "$ARNET_HOME/secrets/agent_ca.key" ]] && cp -a "$ARNET_HOME/secrets/agent_ca.key" "$WORK/secrets/"
[[ -f "$ARNET_HOME/pki/agent-ca.pem" ]] && cp -a "$ARNET_HOME/pki/agent-ca.pem" "$WORK/pki/"
[[ -f "$ARNET_HOME/caddy-local-root.crt" ]] && cp -a "$ARNET_HOME/caddy-local-root.crt" "$WORK/"
(cd "$WORK" && sha256sum arnet.dump > SHA256SUMS)

OUT="$OUT_DIR/arnet-$TS.tar.enc"
tar -C "$WORK" -cf - . | openssl enc -aes-256-cbc -pbkdf2 -iter 300000 -salt -pass "file:$PASS_FILE" -out "$OUT"
chmod 600 "$OUT"
sha256sum "$OUT" > "$OUT.sha256"
echo "[backup] OK: $OUT ($(du -h "$OUT" | cut -f1))"

find "$OUT_DIR" -name 'arnet-*.tar.enc*' -type f -mtime +"$KEEP_DAYS" -print -delete || true
echo "[backup] Pamiętaj: kopia poza serwerem (rsync/S3/NAS) + klucz backupu w sejfie haseł. Test odtworzenia co kwartał."
