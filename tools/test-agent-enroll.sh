#!/usr/bin/env bash
# Ar-Net — test protokołu agenta (F2) bez Windows: openssl + curl + python3.
# Symuluje agenta: generuje klucz ECDSA P-256 i CSR, rejestruje się tokenem, a następnie
# po mTLS wysyła heartbeat, inventory, pobiera komendy, wysyła telemetrię (gzip) i sprawdza update-check.
#
# Użycie:
#   ./tools/test-agent-enroll.sh --server https://panel.example:9443 --token arnet-enr-XXXX \
#        [--cacert /opt/arnet/caddy-local-root.crt] [--host TEST-PC-01] [--dir ./agent-sim] [--loop N]
#
# Token: panel → Agenci → Tokeny rejestracji (lub na serwerze: arnetctl agent token --tenant default).
# Uwaga: adres IP, z którego uruchamiasz skrypt, musi być na allowliście "agent" (port 9443).
set -euo pipefail
SERVER=""; TOKEN=""; CACERT=""; HOST="SIM-$(hostname -s | tr -cd 'A-Za-z0-9-' | cut -c1-20)"; DIR="./agent-sim"; LOOP=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="${2%/}"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --cacert) CACERT="$2"; shift 2 ;;
    --host) HOST="$2"; shift 2 ;;
    --dir) DIR="$2"; shift 2 ;;
    --loop) LOOP="$2"; shift 2 ;;
    -h|--help) sed -n 2,12p "$0"; exit 0 ;;
    *) echo "Nieznana opcja: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$SERVER" ]] || { echo "Podaj --server https://HOST:9443" >&2; exit 2; }
for b in openssl curl python3; do command -v "$b" >/dev/null || { echo "Brak programu: $b" >&2; exit 2; }; done
mkdir -p "$DIR"; chmod 700 "$DIR"
TLS=(--tlsv1.3 -sS --max-time 20)
# dodatkowe opcje curl, np. ARNET_CURL_EXTRA="--resolve panel.example:9443:203.0.113.10"
# shellcheck disable=SC2206
[[ -n "${ARNET_CURL_EXTRA:-}" ]] && TLS+=(${ARNET_CURL_EXTRA})
[[ -n "$CACERT" ]] && TLS+=(--cacert "$CACERT")
json() { python3 -c "$1"; }
pp() { python3 -c '
import sys,json
d=sys.stdin.read()
try: print(json.dumps(json.loads(d),indent=2,ensure_ascii=False))
except Exception: print(d.strip() or "(pusta odpowiedź)")'; }

if [[ ! -s "$DIR/agent.crt" ]]; then
  [[ -n "$TOKEN" ]] || { echo "Brak certyfikatu w $DIR — podaj --token do rejestracji." >&2; exit 2; }
  echo "== 1. Klucz ECDSA P-256 + CSR"
  openssl ecparam -name prime256v1 -genkey -noout -out "$DIR/agent.key" 2>/dev/null
  chmod 600 "$DIR/agent.key"
  openssl req -new -key "$DIR/agent.key" -subj "/CN=$HOST" -out "$DIR/agent.csr" 2>/dev/null
  echo "== 2. POST /agent/v1/enroll (bez certyfikatu klienta)"
  BODY="$(CSR="$(cat "$DIR/agent.csr")" TOKEN="$TOKEN" HOST="$HOST" json 'import json,os,platform; print(json.dumps({"enrollment_token":os.environ["TOKEN"],"csr_pem":os.environ["CSR"],"hostname":os.environ["HOST"],"machine_guid":"sim-"+os.environ["HOST"].lower(),"os_version":"Simulator on "+platform.platform(),"agent_version":"0.2.0-sim"}))')"
  RESP="$(curl "${TLS[@]}" -w '\n%{http_code}' -H 'Content-Type: application/json' --data-binary "$BODY" "$SERVER/agent/v1/enroll")"
  CODE="${RESP##*$'\n'}"; RESP="${RESP%$'\n'*}"
  if [[ "$CODE" != "201" ]]; then echo "Rejestracja nieudana (HTTP $CODE):"; echo "$RESP" | pp; exit 1; fi
  echo "$RESP" | python3 -c 'import sys,json; d=json.load(sys.stdin); open(sys.argv[1]+"/agent.crt","w").write(d["cert_pem"]); open(sys.argv[1]+"/agent-ca.pem","w").write(d["ca_chain_pem"]); open(sys.argv[1]+"/agent_id","w").write(d["agent_id"]); print("agent_id:", d["agent_id"], "| cert ważny do:", d["cert_not_after"])' "$DIR"
  openssl x509 -in "$DIR/agent.crt" -noout -subject -ext subjectAltName 2>/dev/null | sed 's/^/   /'
else
  echo "== Certyfikat istnieje ($DIR/agent.crt) — pomijam rejestrację"
fi

MTLS=("${TLS[@]}" --cert "$DIR/agent.crt" --key "$DIR/agent.key" -H 'Content-Type: application/json')
call() { # metoda ścieżka [body]
  local out code
  if [[ $# -ge 3 ]]; then out="$(curl "${MTLS[@]}" -X "$1" -w '\n%{http_code}' --data-binary "$3" "$SERVER$2")"
  else out="$(curl "${MTLS[@]}" -X "$1" -w '\n%{http_code}' "$SERVER$2")"; fi
  code="${out##*$'\n'}"; echo "-- $1 $2 → HTTP $code"; echo "${out%$'\n'*}" | pp
}
echo "== 3. Heartbeat (mTLS)"
call POST /agent/v1/heartbeat '{"agent_version":"0.2.0-sim","uptime_sec":42,"modules_status":{"heartbeat":"ok","inventory":"ok"}}'
echo "== 4. Inventory"
INV="$(HOST="$HOST" json 'import json,os,platform; print(json.dumps({"data":{"hostname":os.environ["HOST"],"os_version":"Simulator on "+platform.platform(),"agent_version":"0.2.0-sim","cpu_count":os.cpu_count(),"source":"test-agent-enroll.sh"}}))')"
call POST /agent/v1/inventory "$INV"
echo "== 5. Komendy (pull)"
call GET /agent/v1/commands
echo "== 6. Telemetria (gzip, idempotentna po batch_id)"
TEL="$(json 'import json,datetime,uuid; print(json.dumps({"batch_id":"sim-"+uuid.uuid4().hex,"security_events":[{"event_id":4625,"time_created":datetime.datetime.now(datetime.timezone.utc).isoformat(),"account":"SIM\\\\test","source_ip":"198.51.100.7","logon_type":3,"severity":"medium"}]}))')"
printf '%s' "$TEL" | gzip -c > "$DIR/tel.json.gz"
out="$(curl "${MTLS[@]}" -H 'Content-Encoding: gzip' -w '\n%{http_code}' --data-binary @"$DIR/tel.json.gz" "$SERVER/agent/v1/telemetry")"
echo "-- POST /agent/v1/telemetry → HTTP ${out##*$'\n'}"; echo "${out%$'\n'*}" | pp
echo "== 7. Update-check (F2: 204 = brak aktualizacji)"
curl "${MTLS[@]}" -o /dev/null -w '-- GET /agent/v1/update-check → HTTP %{http_code}\n' "$SERVER/agent/v1/update-check"

for ((i = 1; i <= LOOP; i++)); do
  sleep 60
  echo "== heartbeat #$i ($(date +%T))"
  call POST /agent/v1/heartbeat '{"agent_version":"0.2.0-sim","uptime_sec":'"$((42 + 60 * i))"'}'
done
echo "Gotowe. Agent powinien być widoczny w panelu: Agenci (status online). Odwołanie w panelu → kolejne wywołanie zwróci 403 agent_revoked."
