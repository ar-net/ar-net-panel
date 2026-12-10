#!/usr/bin/env bash
# Ar-Net Control Panel — instalator (Docker Compose) dla Ubuntu Server 22.04+ LTS (amd64):
# 22.04 / 24.04 / 26.04 (inne wydania Ubuntu: ostrzeżenie i pytanie o zgodę).
# Idempotentny: ponowne uruchomienie aktualizuje obraz/konfigurację, zachowując sekrety i dane.
set -euo pipefail
umask 027

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARNET_PKG_VERSION="$(tr -d '[:space:]' < "$SRC_DIR/VERSION")"
VERSION="$ARNET_PKG_VERSION"
# Uwaga: /etc/os-release też definiuje VERSION — poniżej przywracamy wersję paczki.
ARNET_HOME="${ARNET_HOME:-/opt/arnet}"
LOG_FILE="/var/log/arnet-install.log"

# ---------- parametry (flagi > zmienne środowiskowe > istniejący .env > domyślne) ----------
DOMAIN="${ARNET_DOMAIN:-}"
ADMIN_EMAIL="${ARNET_ADMIN_EMAIL:-}"
ALLOW="${ARNET_ALLOWLIST_CIDRS:-}"
AGENT_ALLOW="${ARNET_AGENT_ALLOWLIST_CIDRS:-}"
TLS_MODE="${ARNET_TLS_MODE:-}"
ACME_EMAIL="${ARNET_ACME_EMAIL:-}"
BUILD_MODE="${ARNET_BUILD_MODE:-}"
DEMO="${ARNET_DEMO_DATA:-}"
FIREWALL="${ARNET_FIREWALL:-no}"
BACKUP_TIMER="${ARNET_BACKUP_TIMER:-yes}"
DOCKER_SOURCE="${ARNET_DOCKER_SOURCE:-docker}"   # docker = repo download.docker.com, ubuntu = pakiety Ubuntu
ASSUME_YES="${ARNET_ASSUME_YES:-no}"

usage() {
  cat <<USAGE
Ar-Net Control Panel ${VERSION} — instalator Docker (Ubuntu 22.04 / 24.04 / 26.04 LTS)

Użycie: sudo ./install.sh [opcje]

  --domain NAZWA          domena lub adres IP panelu (np. panel.firma.pl)          [ARNET_DOMAIN]
  --domain-alias LISTA    dodatkowe hosty (IP/domeny) po przecinku, ten sam panel  [ARNET_DOMAIN_ALIASES]
  --admin-email E         login pierwszego administratora                         [ARNET_ADMIN_EMAIL]
  --allow CIDRY           dozwolone adresy panelu, np. "203.0.113.10/32,10.0.0.0/8" [ARNET_ALLOWLIST_CIDRS]
  --agent-allow CIDRY     dozwolone adresy agentów (port 9443/8443, F2)           [ARNET_AGENT_ALLOWLIST_CIDRS]
  --tls internal|acme|custom
                          internal = własne CA Caddy (domyślnie, certyfikat do zaimportowania)
                          acme     = Let's Encrypt (wymaga domeny i publicznego portu 80)
                          custom   = własny cert: ${ARNET_HOME}/tls/cert.pem + key.pem   [ARNET_TLS_MODE]
  --acme-email E          e-mail dla Let's Encrypt                                [ARNET_ACME_EMAIL]
  --prebuilt              użyj binarki z paczki zamiast kompilacji w Dockerze     [ARNET_BUILD_MODE=prebuilt]
  --build-from-source     kompilacja w multi-stage Dockerfile (domyślnie)
  --demo                  dane przykładowe na Przeglądzie (prezentacje)           [ARNET_DEMO_DATA=true]
  --firewall              włącz filtr DOCKER-USER (443/9443/8443 z allowlist)    [ARNET_FIREWALL=yes]
  --no-backup-timer       nie instaluj codziennego backupu (systemd timer)
  --docker-from-ubuntu    Docker z repozytorium Ubuntu (docker.io) zamiast download.docker.com
  --yes                   tryb nieinteraktywny
  --skip-checksums        AWARYJNIE: pomiń weryfikację checksums.sha256 (niezalecane)
  -h, --help

Przykład:
  sudo ./install.sh --domain panel.ar-net.info --admin-email admin@ar-net.info \\
       --allow "203.0.113.10/32,198.51.100.0/24" --tls internal
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --domain-alias) DOMAIN_ALIASES="$2"; shift 2 ;;
    --admin-email) ADMIN_EMAIL="$2"; shift 2 ;;
    --allow) ALLOW="$2"; shift 2 ;;
    --agent-allow) AGENT_ALLOW="$2"; shift 2 ;;
    --tls) TLS_MODE="$2"; shift 2 ;;
    --acme-email) ACME_EMAIL="$2"; shift 2 ;;
    --prebuilt) BUILD_MODE="prebuilt"; shift ;;
    --build-from-source) BUILD_MODE="source"; shift ;;
    --demo) DEMO="true"; shift ;;
    --firewall) FIREWALL="yes"; shift ;;
    --no-backup-timer) BACKUP_TIMER="no"; shift ;;
    --docker-from-ubuntu) DOCKER_SOURCE="ubuntu"; shift ;;
    --yes|-y) ASSUME_YES="yes"; shift ;;
    --skip-checksums) SKIP_CHECKSUMS="yes"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Nieznana opcja: $1" >&2; usage; exit 2 ;;
  esac
done

# ---------- helpers ----------
c_cyan=$'\e[36m'; c_mag=$'\e[35m'; c_yel=$'\e[33m'; c_red=$'\e[31m'; c_off=$'\e[0m'
[[ -t 1 ]] || { c_cyan=""; c_mag=""; c_yel=""; c_red=""; c_off=""; }
step() { echo; echo "${c_cyan}==>${c_off} $*"; }
warn() { echo "${c_yel}UWAGA:${c_off} $*" >&2; }
die()  { echo "${c_red}BŁĄD:${c_off} $*" >&2; exit 1; }
confirm() {
  [[ "$ASSUME_YES" == "yes" ]] && return 0
  local ans; read -r -p "$1 [t/N] " ans || true
  [[ "$ans" =~ ^([tTyY]|tak|TAK|yes)$ ]]
}
ask() { # ask VAR "Pytanie" "domyślna"
  local __v="$1" q="$2" def="${3:-}" ans
  if [[ "$ASSUME_YES" == "yes" ]]; then printf -v "$__v" '%s' "$def"; return; fi
  read -r -p "$q${def:+ [$def]}: " ans || true
  printf -v "$__v" '%s' "${ans:-$def}"
}
env_get() { # odczyt z istniejącego .env
  [[ -f "$ARNET_HOME/.env" ]] || return 0
  grep -E "^$1=" "$ARNET_HOME/.env" | tail -n1 | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//'
}

valid_cidr() { # IPv4/IPv6 adres lub CIDR; odrzuca zakresy zbyt szerokie
  local c="$1" ip bits
  ip="${c%/*}"; bits=""; [[ "$c" == */* ]] && bits="${c#*/}"
  if [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    for o in "${BASH_REMATCH[@]:1}"; do (( o <= 255 )) || return 1; done
    [[ -z "$bits" ]] && return 0
    [[ "$bits" =~ ^[0-9]+$ ]] && (( bits >= 8 && bits <= 32 ))
  elif [[ "$ip" =~ ^[0-9a-fA-F:]+$ && "$ip" == *:* ]]; then
    [[ -z "$bits" ]] && return 0
    [[ "$bits" =~ ^[0-9]+$ ]] && (( bits >= 16 && bits <= 128 ))
  else
    return 1
  fi
}
normalize_list() { echo "$1" | tr ' ;\n\t' ',,,,' | tr -s ',' | sed -e 's/^,//' -e 's/,$//'; }
validate_list() {
  local list="$1" c
  IFS=',' read -r -a arr <<< "$list"
  [[ ${#arr[@]} -gt 0 ]] || return 1
  for c in "${arr[@]}"; do valid_cidr "$c" || die "Nieprawidłowy lub zbyt szeroki wpis allowlist: '$c' (min. /8 IPv4, /16 IPv6)"; done
}

# ---------- 0. wymagania ----------
[[ $EUID -eq 0 ]] || die "Uruchom jako root: sudo ./install.sh"
mkdir -p "$(dirname "$LOG_FILE")"; touch "$LOG_FILE"; chmod 600 "$LOG_FILE"
exec 3>&1   # fd 3 = terminal bez logowania (hasło jednorazowe nie trafia do logu)
exec > >(tee -a "$LOG_FILE") 2>&1
echo "---- $(date -Is) install.sh ${VERSION} ----"

step "Sprawdzam system"
. /etc/os-release
VERSION="$ARNET_PKG_VERSION"
SUPPORTED_UBUNTU="22.04 24.04 26.04"
if [[ "${ID:-}" == "ubuntu" && " $SUPPORTED_UBUNTU " == *" ${VERSION_ID:-} "* ]]; then
  echo "System: ${PRETTY_NAME} — wspierany."
elif [[ "${ID:-}" == "ubuntu" ]]; then
  ver_major="${VERSION_ID%%.*}"
  if [[ "$ver_major" =~ ^[0-9]+$ && "$ver_major" -ge 22 ]]; then
    warn "Wykryto ${PRETTY_NAME}. Wspierane wydania: Ubuntu ${SUPPORTED_UBUNTU// / \/ } LTS. Nowsze wydania zwykle działają (całość w Dockerze)."
  else
    warn "Wykryto ${PRETTY_NAME}. Wymagane Ubuntu 22.04 lub nowsze — starsze wydania nie są wspierane."
  fi
  confirm "Kontynuować mimo to?" || die "Przerwano."
else
  warn "Wykryto ${PRETTY_NAME:-nieznany system}. Instalator jest przygotowany dla Ubuntu Server 22.04 / 24.04 / 26.04 LTS."
  confirm "Kontynuować mimo to?" || die "Przerwano."
fi
[[ "$(uname -m)" == "x86_64" ]] || die "Wymagana architektura amd64 (x86_64)."
cd "$SRC_DIR"
verify_checksums() {
  # Pliki opcjonalne (np. prebuilt ZIP agenta w agent-windows/dist/) mogą nie występować w paczce
  # „panel” — brak takiego pliku = ostrzeżenie, nie błąd. Brak pliku obowiązkowego lub zła suma = błąd.
  local f="checksums.sha256" ok=0 bad=0 miss=0 optmiss=0 sum path
  [[ -f "$f" ]] || { warn "Brak checksums.sha256 — pomijam weryfikację sum."; return 0; }
  while read -r sum path; do
    [[ -z "${sum:-}" || "${sum:0:1}" == "#" ]] && continue
    path="${path#\*}"
    if [[ ! -e "$path" ]]; then
      case "$path" in
        ./agent-windows/dist/*|agent-windows/dist/*) optmiss=$((optmiss+1)); warn "Pomijam brakujący plik opcjonalny: $path" ;;
        *) miss=$((miss+1)); echo "BRAK: $path" >&2 ;;
      esac
      continue
    fi
    if [[ "$(sha256sum "$path" | cut -d' ' -f1)" == "$sum" ]]; then ok=$((ok+1)); else bad=$((bad+1)); echo "NIEZGODNA SUMA: $path" >&2; fi
  done < "$f"
  if (( bad > 0 || miss > 0 )); then
    die "Suma kontrolna paczki niezgodna (złe: $bad, brakujące: $miss) — paczka uszkodzona lub zmodyfikowana. Awaryjnie: --skip-checksums (niezalecane)."
  fi
  echo "Sumy kontrolne OK ($ok plików$( (( optmiss > 0 )) && echo ", pominięto opcjonalnych: $optmiss"))."
}
if [[ "${SKIP_CHECKSUMS:-no}" == "yes" ]]; then
  warn "Pominięto weryfikację sum kontrolnych (--skip-checksums)."
else
  verify_checksums
fi

# ---------- 1. parametry ----------
step "Parametry instalacji"
DOMAIN="${DOMAIN:-$(env_get ARNET_DOMAIN)}"
DOMAIN_ALIASES="${DOMAIN_ALIASES:-$(env_get ARNET_DOMAIN_ALIASES)}"
ALLOW="${ALLOW:-$(env_get ARNET_ALLOWLIST_CIDRS)}"
AGENT_ALLOW="${AGENT_ALLOW:-$(env_get ARNET_AGENT_ALLOWLIST_CIDRS)}"
TLS_MODE="${TLS_MODE:-$(env_get ARNET_TLS_MODE)}"; TLS_MODE="${TLS_MODE:-internal}"
ACME_EMAIL="${ACME_EMAIL:-$(env_get ARNET_ACME_EMAIL)}"
BUILD_MODE="${BUILD_MODE:-$(env_get ARNET_BUILD_MODE)}"; BUILD_MODE="${BUILD_MODE:-source}"
DEMO="${DEMO:-$(env_get ARNET_DEMO_DATA)}"; DEMO="${DEMO:-false}"

if [[ -z "$DOMAIN" ]]; then
  def_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  ask DOMAIN "Domena lub adres IP panelu" "${def_ip:-}"
fi
[[ -n "$DOMAIN" ]] || die "Podaj --domain."
[[ "$DOMAIN" =~ ^[A-Za-z0-9.:-]+$ ]] || die "Nieprawidłowa domena/adres: $DOMAIN"
# Gdy podano nazwę hosta (nie sam IP), domyślnie dodaj LAN IP jako alias — panel działa też po https://IP/.
if [[ -z "$DOMAIN_ALIASES" && "$DOMAIN" =~ [A-Za-z] ]]; then
  lan_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  if [[ "$lan_ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ && "$lan_ip" != "$DOMAIN" ]]; then
    DOMAIN_ALIASES="$lan_ip"
  fi
fi
DOMAIN_ALIASES="$(normalize_list "${DOMAIN_ALIASES:-}")"
if [[ -n "$DOMAIN_ALIASES" ]]; then
  for _a in $(echo "$DOMAIN_ALIASES" | tr ',' ' '); do
    [[ "$_a" =~ ^[A-Za-z0-9.:-]+$ ]] || die "Nieprawidłowy alias domeny/IP: $_a"
  done
fi

if [[ -z "$ALLOW" ]]; then
  ssh_ip="${SSH_CLIENT:-}"; ssh_ip="${ssh_ip%% *}"
  [[ -n "$ssh_ip" ]] || ssh_ip="$(who -m 2>/dev/null | sed -n 's/.*(\([0-9a-fA-F.:]*\)).*/\1/p' | head -n1)"
  echo "Panel będzie dostępny WYŁĄCZNIE z adresów z listy (fail-closed)."
  [[ -n "$ssh_ip" ]] && echo "Twoje bieżące połączenie SSH pochodzi z: $ssh_ip"
  ask ALLOW "Dozwolone adresy/CIDR panelu (po przecinku)" "${ssh_ip:+$ssh_ip/32}"
fi
ALLOW="$(normalize_list "$ALLOW")"
[[ -n "$ALLOW" ]] || die "Allowlist panelu nie może być pusta (--allow)."
validate_list "$ALLOW"
AGENT_ALLOW="$(normalize_list "$AGENT_ALLOW")"
[[ -z "$AGENT_ALLOW" ]] || validate_list "$AGENT_ALLOW"

case "$TLS_MODE" in
  internal) TLS_DIRECTIVE="internal"; GLOBAL_OPTS="skip_install_trust" ;;
  acme)
    [[ "$DOMAIN" =~ [A-Za-z] ]] || die "Tryb acme wymaga nazwy domenowej (nie adresu IP)."
    [[ -n "$ACME_EMAIL" ]] || ask ACME_EMAIL "E-mail dla Let's Encrypt" "$ADMIN_EMAIL"
    [[ "$ACME_EMAIL" == *@* ]] || die "Podaj --acme-email."
    TLS_DIRECTIVE="$ACME_EMAIL"; GLOBAL_OPTS="email $ACME_EMAIL"
    warn "ACME HTTP-01 wymaga dostępu Let's Encrypt do portu 80 z Internetu (port 80 nie jest objęty allowlist w Caddy; przy --firewall port 80 pozostaje otwarty)." ;;
  custom)
    TLS_DIRECTIVE="/etc/arnet/tls/cert.pem /etc/arnet/tls/key.pem"; GLOBAL_OPTS="" ;;
  *) die "Nieznany tryb TLS: $TLS_MODE (internal|acme|custom)" ;;
esac
[[ "$BUILD_MODE" == "source" || "$BUILD_MODE" == "prebuilt" ]] || die "ARNET_BUILD_MODE musi być source lub prebuilt"

FIRST_INSTALL="yes"; [[ -f "$ARNET_HOME/.env" ]] && FIRST_INSTALL="no"
if [[ "$FIRST_INSTALL" == "yes" && -z "$ADMIN_EMAIL" ]]; then
  ask ADMIN_EMAIL "E-mail (login) pierwszego administratora" ""
fi

cat <<SUMMARY
  Katalog:         $ARNET_HOME
  Domena/adres:    $DOMAIN
  TLS:             $TLS_MODE
  Allowlist panel: $ALLOW
  Allowlist agent: ${AGENT_ALLOW:-(brak — API agentów zablokowane)}
  Budowanie:       $BUILD_MODE
  Dane demo:       $DEMO
  Firewall:        $FIREWALL (DOCKER-USER)
  Admin:           ${ADMIN_EMAIL:-(bez zmian)}
SUMMARY
confirm "Rozpocząć instalację?" || die "Przerwano."

# ---------- 2. pakiety i Docker ----------
step "Instaluję pakiety systemowe"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl openssl gnupg tzdata >/dev/null

if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  echo "Docker już zainstalowany: $(docker --version)"
else
  step "Instaluję Docker Engine + Compose plugin ($DOCKER_SOURCE)"
  CODENAME="${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}"
  if [[ "$DOCKER_SOURCE" == "docker" ]] && ! curl -fsSL --max-time 20 -o /dev/null "https://download.docker.com/linux/ubuntu/dists/${CODENAME}/Release"; then
    warn "Repozytorium download.docker.com nie ma (jeszcze) gałęzi '${CODENAME}' — używam pakietów Docker z Ubuntu (docker.io + docker-compose-v2)."
    DOCKER_SOURCE="ubuntu"
  fi
  if [[ "$DOCKER_SOURCE" == "ubuntu" ]]; then
    apt-get install -y -qq docker.io >/dev/null
    apt-get install -y -qq docker-compose-v2 >/dev/null || die "Brak pakietu docker-compose-v2 w repozytoriach Ubuntu ${VERSION_ID} — włącz 'universe' lub użyj repozytorium Docker (bez --docker-from-ubuntu)."
    apt-get install -y -qq docker-buildx >/dev/null 2>&1 || warn "Pakiet docker-buildx niedostępny — budowanie klasycznym builderem Dockera."
  else
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${CODENAME} stable" \
      > /etc/apt/sources.list.d/docker.list
    apt-get update -qq
    apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
  fi
  systemctl enable --now docker
fi
docker compose version >/dev/null || die "Brak 'docker compose' (plugin Compose v2)."

# ---------- 3. katalogi i pliki ----------
step "Przygotowuję $ARNET_HOME"
install -d -m 0750 "$ARNET_HOME" "$ARNET_HOME/deploy" "$ARNET_HOME/bin" "$ARNET_HOME/src" "$ARNET_HOME/tls" "$ARNET_HOME/pki"
install -d -m 0700 "$ARNET_HOME/secrets" "$ARNET_HOME/backups"
cp -f compose.yaml Dockerfile .dockerignore VERSION "$ARNET_HOME/"
rm -rf "$ARNET_HOME/tools"; cp -r tools "$ARNET_HOME/tools"; chmod 0755 "$ARNET_HOME/tools/"*.sh
cp -rf deploy/. "$ARNET_HOME/deploy/"
install -m 0755 bin/arnet-server "$ARNET_HOME/bin/arnet-server"
rm -rf "$ARNET_HOME/src/server"; cp -r src/server "$ARNET_HOME/src/server"
chmod 755 "$ARNET_HOME/deploy/db-init/"*.sh
install -m 0750 deploy/scripts/arnetctl /usr/local/sbin/arnetctl
for f in docs/*.md README.md INSTALL.md SECURITY.md; do [[ -f "$f" ]] && install -D -m 0640 "$f" "$ARNET_HOME/docs/$(basename "$f")"; done
if [[ "$TLS_MODE" == "custom" ]]; then
  [[ -f "$ARNET_HOME/tls/cert.pem" && -f "$ARNET_HOME/tls/key.pem" ]] || die "Tryb custom: umieść cert.pem i key.pem w $ARNET_HOME/tls/ i uruchom ponownie."
fi

# ---------- 4. sekrety ----------
step "Sekrety (generowane tylko, jeśli nie istnieją)"
gen_secret() { # plik, format(hex|b64), uid:gid, tryb
  local f="$ARNET_HOME/secrets/$1"
  if [[ ! -s "$f" ]]; then
    if [[ "$2" == "hex" ]]; then openssl rand -hex 32 > "$f"; else openssl rand -base64 32 > "$f"; fi
    echo "  wygenerowano: $1"
  else
    echo "  istnieje:     $1"
  fi
  chown "$3" "$f"; chmod "$4" "$f"
}
# postgres w kontenerze = uid 999; arnet-server (distroless nonroot) = uid/gid 65532
gen_secret db_owner_password hex 999:65532 0440
gen_secret db_app_password   hex 999:65532 0440
gen_secret master_key        b64 65532:65532 0400
gen_secret backup_passphrase hex 0:0 0400

# F2 — CA agentów (ECDSA P-256, 10 lat). Klucz: secrets/agent_ca.key (tylko arnet-server),
# certyfikat: pki/agent-ca.pem (Caddy: trust_pool client_auth; arnet-server: podpis CSR).
if [[ ! -s "$ARNET_HOME/secrets/agent_ca.key" || ! -s "$ARNET_HOME/pki/agent-ca.pem" ]]; then
  [[ -s "$ARNET_HOME/pki/agent-ca.pem" ]] && cp -a "$ARNET_HOME/pki/agent-ca.pem" "$ARNET_HOME/pki/agent-ca.pem.orphan.$(date +%s)"
  openssl ecparam -name prime256v1 -genkey -noout -out "$ARNET_HOME/secrets/agent_ca.key"
  openssl req -x509 -new -key "$ARNET_HOME/secrets/agent_ca.key" -sha256 -days 3650 \
    -subj "/O=Ar-Net/OU=Ar-Net/CN=Ar-Net Agent CA $(hostname -s)" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" -out "$ARNET_HOME/pki/agent-ca.pem"
  echo "  wygenerowano: CA agentów (pki/agent-ca.pem, secrets/agent_ca.key)"
else
  echo "  istnieje:     CA agentów"
fi
chown 65532:65532 "$ARNET_HOME/secrets/agent_ca.key"; chmod 0400 "$ARNET_HOME/secrets/agent_ca.key"
chown 0:0 "$ARNET_HOME/pki/agent-ca.pem"; chmod 0644 "$ARNET_HOME/pki/agent-ca.pem"

# Command-signing key (ECDSA P-256) — agents verify wu_*/self_update/network_probe envelopes.
if [[ ! -s "$ARNET_HOME/secrets/command_sign.key" ]]; then
  openssl ecparam -name prime256v1 -genkey -noout -out "$ARNET_HOME/secrets/command_sign.key"
  echo "  wygenerowano: klucz podpisu komend (secrets/command_sign.key)"
fi
chown 65532:65532 "$ARNET_HOME/secrets/command_sign.key"; chmod 0400 "$ARNET_HOME/secrets/command_sign.key"

# ---------- 5. konfiguracja ----------
step "Zapisuję konfigurację (.env, Caddyfile)"
SERVER_PIN="$(env_get ARNET_AGENT_SERVER_PIN || true)"
ARNET_IMAGE_TAG="$(echo "${ARNET_PKG_VERSION:-0.5.0}" | tr -cd 'A-Za-z0-9._-')"
[[ -n "$ARNET_IMAGE_TAG" ]] || ARNET_IMAGE_TAG="0.5.0"
cat > "$ARNET_HOME/.env" <<ENV
# Ar-Net Control Panel — konfiguracja (wygenerowano $(date -Is)). Plik 0600.
ARNET_VERSION=${ARNET_IMAGE_TAG}
ARNET_DOMAIN=${DOMAIN}
ARNET_DOMAIN_ALIASES=${DOMAIN_ALIASES}
ARNET_ALLOWLIST_CIDRS=${ALLOW}
ARNET_AGENT_ALLOWLIST_CIDRS=${AGENT_ALLOW}
ARNET_TLS_MODE=${TLS_MODE}
ARNET_ACME_EMAIL=${ACME_EMAIL}
ARNET_BUILD_MODE=${BUILD_MODE}
ARNET_DEMO_DATA=${DEMO}
ARNET_DB_IMAGE=postgres:16
ARNET_CADDY_IMAGE=caddy:2
ARNET_AGENT_SERVER_PIN=${SERVER_PIN:-}
ENV
chmod 600 "$ARNET_HOME/.env"

caddy_list() { echo "$1" | tr ',' ' '; }
PANEL_C="$(caddy_list "$ALLOW")"
AGENT_C="$(caddy_list "${AGENT_ALLOW:-127.0.0.1/32}")"
# Format hosta Caddy: IPv6 w nawiasach.
caddy_host() { local h="$1"; [[ "$h" == *:* && "$h" != \[* ]] && echo "[$h]" || echo "$h"; }
SITE_BLOCK="https://$(caddy_host "$DOMAIN")"
# Primary agent port 9443; keep 8443 for existing agents with legacy server_url.
SITE_BLOCK_AGENT="https://$(caddy_host "$DOMAIN"):9443, https://$(caddy_host "$DOMAIN"):8443"
DEFAULT_SNI=""
if [[ "$DOMAIN" =~ ^[0-9.]+$ || "$DOMAIN" == *:* ]]; then
  DEFAULT_SNI="$DOMAIN"
fi
for _a in $(echo "$DOMAIN_ALIASES" | tr ',' ' '); do
  [[ -z "$_a" || "$_a" == "$DOMAIN" ]] && continue
  SITE_BLOCK+=", https://$(caddy_host "$_a")"
  SITE_BLOCK_AGENT+=", https://$(caddy_host "$_a"):9443, https://$(caddy_host "$_a"):8443"
  # Preferuj IPv4 alias jako default_sni (klient bez SNI / połączenie po IP).
  if [[ -z "$DEFAULT_SNI" && "$_a" =~ ^[0-9.]+$ ]]; then
    DEFAULT_SNI="$_a"
  fi
done
# default_sni: połączenia bez SNI (często agenci po IP) trafiają w właściwą witrynę + mTLS.
if [[ -n "$DEFAULT_SNI" ]]; then
  GLOBAL_OPTS="${GLOBAL_OPTS:+$GLOBAL_OPTS\n\t}default_sni $DEFAULT_SNI"
fi
# Escape & for sed replacement safety on site blocks (no & expected in hosts).
sed -e "s|__GLOBAL_OPTIONS__|${GLOBAL_OPTS}|" \
    -e "s|__SITE_BLOCK__|${SITE_BLOCK}|g" \
    -e "s|__SITE_BLOCK_AGENT__|${SITE_BLOCK_AGENT}|g" \
    -e "s|__TLS__|${TLS_DIRECTIVE}|g" \
    -e "s|__PANEL_CIDRS__|${PANEL_C}|" -e "s|__AGENT_CIDRS__|${AGENT_C}|" \
    "$ARNET_HOME/deploy/caddy/Caddyfile.tmpl" > "$ARNET_HOME/Caddyfile"
chmod 644 "$ARNET_HOME/Caddyfile"

# ---------- 6. obraz i start ----------
cd "$ARNET_HOME"
dc() { docker compose --project-directory "$ARNET_HOME" -f "$ARNET_HOME/compose.yaml" --env-file "$ARNET_HOME/.env" "$@"; }

step "Pobieram obrazy (postgres, caddy)"
dc pull db caddy

step "Buduję obraz arnet-server ($BUILD_MODE)"
if ! dc build server; then
  if [[ "$BUILD_MODE" == "source" ]]; then
    warn "Kompilacja ze źródeł nie powiodła się — używam zweryfikowanej binarki z paczki (prebuilt)."
    BUILD_MODE=prebuilt; sed -i 's/^ARNET_BUILD_MODE=.*/ARNET_BUILD_MODE=prebuilt/' .env
    dc build server
  else
    die "Budowanie obrazu nie powiodło się."
  fi
fi

step "Uruchamiam bazę danych"
dc up -d db
for i in $(seq 1 60); do
  [[ "$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q db)" 2>/dev/null)" == "healthy" ]] && break
  sleep 2; [[ $i -eq 60 ]] && die "PostgreSQL nie wystartował (docker compose logs db)."
done

# Snapshot password hashes before restart on updates — post-deploy must NOT mutate them.
PW_HASH_BEFORE=""
if [[ "$FIRST_INSTALL" == "no" ]]; then
  PW_HASH_BEFORE="$(dc exec -T db psql -U arnet_owner -d arnet -At -c \
    "SELECT email || '=' || md5(password_hash) FROM users ORDER BY email;" 2>/dev/null || true)"
fi

step "Uruchamiam serwer (migracje wykonują się automatycznie) i Caddy"
dc up -d --remove-orphans server caddy
for i in $(seq 1 60); do
  st="$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q server)" 2>/dev/null || echo starting)"
  [[ "$st" == "healthy" ]] && break
  sleep 2; [[ $i -eq 60 ]] && { dc logs --tail 50 server; die "arnet-server nie jest zdrowy."; }
done
dc exec -T server /arnet-server version

# ---------- 7. pierwszy administrator ----------
ADMIN_PW=""
USERS="$(dc exec -T server /arnet-server admin list 2>/dev/null | wc -l)"
if [[ "$USERS" -eq 0 ]]; then
  [[ "$ADMIN_EMAIL" == *@* ]] || die "Podaj --admin-email, aby utworzyć pierwszego administratora."
  step "Tworzę pierwszego administratora"
  ADMIN_PW="$(dc exec -T server /arnet-server admin create --email "$ADMIN_EMAIL" --role admin --quiet | tr -d '\r\n')"
else
  echo "Konta już istnieją — pomijam tworzenie administratora (reset tylko ręcznie: arnetctl admin reset-password --email ... --force)."
fi

# Assert: update/restart never rewrites password hashes (install/bootstrap must not call reset-password).
if [[ "$FIRST_INSTALL" == "no" && -n "$PW_HASH_BEFORE" ]]; then
  step "Weryfikacja: hashe haseł niezmienione po aktualizacji"
  PW_HASH_AFTER="$(dc exec -T db psql -U arnet_owner -d arnet -At -c \
    "SELECT email || '=' || md5(password_hash) FROM users ORDER BY email;")"
  if [[ "$PW_HASH_BEFORE" != "$PW_HASH_AFTER" ]]; then
    die "FAIL: password hashes changed during update (post-deploy must NOT touch password hashes)."
  fi
  echo "OK: password hashes unchanged."
fi

# ---------- 8. certyfikat CA (tryb internal) ----------
if [[ "$TLS_MODE" == "internal" ]]; then
  for i in $(seq 1 30); do
    if dc cp caddy:/data/caddy/pki/authorities/local/root.crt "$ARNET_HOME/caddy-local-root.crt" >/dev/null 2>&1; then
      chmod 644 "$ARNET_HOME/caddy-local-root.crt"; break
    fi
    sleep 2
  done
fi

# ---------- 8b. pin TLS serwera dla agentów (tryb internal) ----------
if [[ -f "$ARNET_HOME/caddy-local-root.crt" && "$TLS_MODE" == "internal" ]]; then
  NEW_PIN="$(openssl x509 -in "$ARNET_HOME/caddy-local-root.crt" -pubkey -noout | openssl pkey -pubin -outform der | sha256sum | cut -d' ' -f1)"
  if [[ "$NEW_PIN" != "$(env_get ARNET_AGENT_SERVER_PIN)" ]]; then
    sed -i "s/^ARNET_AGENT_SERVER_PIN=.*/ARNET_AGENT_SERVER_PIN=${NEW_PIN}/" "$ARNET_HOME/.env"
    dc up -d server >/dev/null 2>&1 || true
  fi
  SERVER_PIN="$NEW_PIN"
fi

# ---------- 8c. paczka agenta Windows z caddy-local-root.crt ----------
# Każda paczka instalacyjna agenta MUSI zawierać CA panelu (Install-ArNetAgent.ps1 używa go domyślnie).
pack_agent_with_ca() {
  local src_zip src_dir out_dir out_zip ver
  ver="$(tr -d '[:space:]' < "$ARNET_HOME/VERSION" 2>/dev/null || echo "$VERSION")"
  out_dir="$ARNET_HOME/downloads/ArNetAgent-${ver}-win-x64"
  out_zip="$ARNET_HOME/downloads/ArNetAgent-${ver}-win-x64.zip"
  install -d -m 0755 "$ARNET_HOME/downloads"
  rm -rf "$out_dir"
  mkdir -p "$out_dir"

  # Prefer newest ArNetAgent-*-win-x64.zip / dir (sort by version), never the first glob hit.
  src_zip="$(ls -1 "$SRC_DIR"/agent-windows/dist/ArNetAgent-*-win-x64.zip \
    "$ARNET_HOME"/agent-windows/dist/ArNetAgent-*-win-x64.zip \
    "$SRC_DIR"/agent-windows/dist/ArNetAgent-*.zip 2>/dev/null | sort -V | tail -1 || true)"
  src_dir=""
  for cand in $(ls -1d "$SRC_DIR"/agent-windows/dist/ArNetAgent-*-win-x64 \
      "$SRC_DIR"/agent-windows/dist/build-win-x64 2>/dev/null | sort -V | tac); do
    [[ -d "$cand" && -f "$cand/ArNetAgent.exe" ]] && src_dir="$cand" && break
  done

  if [[ -n "$src_zip" ]]; then
    unzip -qo "$src_zip" -d "$ARNET_HOME/downloads/_agent_unpack"
    # ZIP może mieć katalog główny albo pliki luźno
    if [[ -f "$ARNET_HOME/downloads/_agent_unpack/ArNetAgent.exe" ]]; then
      cp -a "$ARNET_HOME/downloads/_agent_unpack/." "$out_dir/"
    else
      local inner
      inner="$(find "$ARNET_HOME/downloads/_agent_unpack" -maxdepth 2 -type f -name ArNetAgent.exe | head -1)"
      [[ -n "$inner" ]] && cp -a "$(dirname "$inner")/." "$out_dir/"
    fi
    rm -rf "$ARNET_HOME/downloads/_agent_unpack"
    echo "  źródło paczki: $src_zip"
  elif [[ -n "$src_dir" ]]; then
    cp -a "$src_dir/." "$out_dir/"
    echo "  źródło katalogu: $src_dir"
  elif [[ -f "$SRC_DIR/agent-windows/scripts/Install-ArNetAgent.ps1" ]]; then
    # Minimalna paczka skryptów — exe może dojść później; CA i tak dołączamy.
    cp -f "$SRC_DIR/agent-windows/scripts/Install-ArNetAgent.ps1" \
         "$SRC_DIR/agent-windows/scripts/Uninstall-ArNetAgent.ps1" \
         "$SRC_DIR/agent-windows/scripts/Set-UpdatePublisherKey.ps1" "$out_dir/" 2>/dev/null || true
  else
    warn "Brak gotowej paczki agenta Windows — pomijam $out_zip (CA: $ARNET_HOME/caddy-local-root.crt)."
    return 0
  fi

  # Always refresh installer scripts from source (PS 5.1 needs UTF-8 BOM + ASCII-safe strings).
  if [[ -f "$SRC_DIR/agent-windows/scripts/Install-ArNetAgent.ps1" ]]; then
    for name in Install-ArNetAgent.ps1 Uninstall-ArNetAgent.ps1 Set-UpdatePublisherKey.ps1; do
      [[ -f "$SRC_DIR/agent-windows/scripts/$name" ]] || continue
      if command -v python3 >/dev/null 2>&1; then
        python3 -c "from pathlib import Path; bom=bytes.fromhex('efbbbf'); p=Path(r'''$SRC_DIR/agent-windows/scripts/$name'''); d=p.read_bytes(); d=d[3:] if d.startswith(bom) else d; Path(r'''$out_dir/$name''').write_bytes(bom+d)"
      else
        cp -f "$SRC_DIR/agent-windows/scripts/$name" "$out_dir/"
      fi
    done
  fi

  if [[ -f "$ARNET_HOME/caddy-local-root.crt" ]]; then
    cp -f "$ARNET_HOME/caddy-local-root.crt" "$out_dir/caddy-local-root.crt"
  else
    warn "Brak caddy-local-root.crt — paczka agenta bez CA (TLS publiczny / custom)."
  fi
  # Publiczny klucz wydawcy OTA (private zostaje w /opt/arnet/secrets/update-publisher/).
  local pub=""
  for cand in \
    "$ARNET_HOME/secrets/update-publisher/public.pem" \
    "$ARNET_HOME/downloads/update-publisher.pem" \
    "$SRC_DIR/agent-windows/update-publisher.pem" \
    "$SRC_DIR/agent-windows/dist/update-publisher.pem"
  do
    [[ -f "$cand" ]] && pub="$cand" && break
  done
  if [[ -n "$pub" ]]; then
    cp -f "$pub" "$out_dir/update-publisher.pem"
    echo "  klucz wydawcy: $pub → update-publisher.pem"
  else
    warn "Brak update-publisher.pem — OTA zablokowane do ręcznej instalacji klucza."
  fi
  # Pin do pliku pomocniczego (opcjonalnie, nie sekret)
  [[ -n "${SERVER_PIN:-}" ]] && printf '%s\n' "$SERVER_PIN" > "$out_dir/server-pin.txt"
  (
    cd "$ARNET_HOME/downloads"
    # Repackaging changes the ZIP bytes, so an earlier publisher signature is invalid.
    rm -f "$out_zip.sig"
    rm -f "$out_zip"
    if command -v zip >/dev/null 2>&1; then
      (cd "$(basename "$out_dir")" && zip -qr "../$(basename "$out_zip")" .)
    else
      python3 -m zipfile -c "$(basename "$out_zip")" "$(basename "$out_dir")"
    fi
  )
  chmod 644 "$out_zip" "$out_dir/caddy-local-root.crt" 2>/dev/null || true
  echo "Paczka agenta (z CA): $out_zip"

  # MSI (budowane na Windows: scripts/build.ps1 -Msi) — obok ZIP, z tym samym CA w środku.
  local out_msi="$ARNET_HOME/downloads/ArNetAgent-${ver}-x64.msi"
  local src_msi=""
  src_msi="$(ls -1 "$SRC_DIR"/agent-windows/dist/ArNetAgent-*-x64.msi \
    "$ARNET_HOME"/agent-windows/dist/ArNetAgent-*-x64.msi 2>/dev/null | sort -V | tail -1 || true)"
  if [[ -n "$src_msi" && -f "$src_msi" ]]; then
    cp -f "$src_msi" "$out_msi"
    chmod 644 "$out_msi" 2>/dev/null || true
    echo "Paczka MSI: $out_msi (źródło: $src_msi)"
  else
    echo "  (brak MSI w dist — zbuduj na Windows: agent-windows/scripts/build.ps1 -Msi)"
  fi
}
if [[ -f "$ARNET_HOME/caddy-local-root.crt" || -d "$SRC_DIR/agent-windows" ]]; then
  step "Buduję paczkę agenta Windows z caddy-local-root.crt"
  pack_agent_with_ca || warn "Nie udało się zbudować paczki agenta z CA."
fi

# ---------- 9. firewall (opcjonalnie) ----------
install -m 0755 deploy/firewall/arnet-docker-user.sh /usr/local/sbin/arnet-docker-user
if [[ "$FIREWALL" == "yes" ]]; then
  step "Filtr DOCKER-USER (443/9443/8443 tylko z allowlist)"
  install -m 0644 deploy/systemd/arnet-firewall.service /etc/systemd/system/arnet-firewall.service
  systemctl daemon-reload
  systemctl enable --now arnet-firewall.service
  /usr/local/sbin/arnet-docker-user status || true
else
  warn "Filtr DOCKER-USER wyłączony. Ochrona: allowlist w Caddy (403) + allowlist aplikacji. Włącz: sudo ./install.sh --firewall"
fi

# ---------- 10. backup ----------
if [[ "$BACKUP_TIMER" == "yes" ]]; then
  step "Codzienny backup (systemd timer, 02:30)"
  install -m 0644 deploy/systemd/arnet-backup.service deploy/systemd/arnet-backup.timer /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable --now arnet-backup.timer >/dev/null
fi

# ---------- 11. podsumowanie ----------
URL="https://${SITE}"
echo
echo "${c_mag}=====================================================================${c_off}"
echo " Ar-Net Control Panel ${VERSION} — zainstalowano"
echo "${c_mag}=====================================================================${c_off}"
echo " Adres panelu:   $URL"
echo " Dostęp z:       $ALLOW"
if [[ -n "$ADMIN_PW" ]]; then
  echo
  echo " Login:            $ADMIN_EMAIL"
  echo " Hasło jednorazowe: (wyświetlone poniżej, poza logiem instalacji)"
  sleep 0.3
  {
    echo
    echo " ┌───────────────────────────────────────────────────────────┐"
    echo "   Hasło jednorazowe: ${c_yel}${ADMIN_PW}${c_off}"
    echo "   Wyświetlane TYLKO TERAZ — nie jest nigdzie zapisywane."
    echo "   Pierwsze logowanie wymusi konfigurację TOTP (QR) i zmianę hasła."
    echo " └───────────────────────────────────────────────────────────┘"
  } >&3
fi
if [[ "$TLS_MODE" == "internal" ]]; then
  echo
  echo " TLS: własne CA Caddy. Zaimportuj do przeglądarek administratorów:"
  echo "      $ARNET_HOME/caddy-local-root.crt"
  echo "      (SHA-256: $(openssl x509 -in "$ARNET_HOME/caddy-local-root.crt" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2))"
fi
echo
echo " Status / logi:  arnetctl status | arnetctl logs [server|caddy|db]"
echo " Backup teraz:   arnetctl backup      (kopie: $ARNET_HOME/backups, szyfrowane)"
echo " Klucz backupu:  $ARNET_HOME/secrets/backup_passphrase  ← SKOPIUJ POZA SERWER (sejf haseł)"
echo " Allowlist CLI:  arnetctl allowlist list | arnetctl allowlist add --scope panel --cidr X"
echo " Log instalacji: $LOG_FILE"
echo
echo " Agenci Windows (F2):"
echo "   API agentów:   https://${SITE}:9443  (mTLS; legacy :8443 nadal nasłuchuje; allowlist: ${AGENT_ALLOW:-BRAK — dodaj: arnetctl allowlist add --scope agent --cidr X i ponów install.sh --agent-allow X})"
echo "   Token:         panel → Agenci → Tokeny rejestracji  (lub: arnetctl agent token --tenant default)"
echo "   CA agentów:    $ARNET_HOME/pki/agent-ca.pem  (klucz: secrets/agent_ca.key — w kopii zapasowej)"
[[ -n "${SERVER_PIN:-}" ]] && echo "   ServerPin:     ${SERVER_PIN}  (+ plik CA dla agenta: $ARNET_HOME/caddy-local-root.crt)"
echo "   Paczka agenta: $ARNET_HOME/downloads/ArNetAgent-*-win-x64.zip  (zawsze zawiera caddy-local-root.crt)"
echo "   Test bez Windows (z komputera w allowliście agentów): tools/test-agent-enroll.sh --server https://${SITE}:9443 --token TOKEN${SERVER_PIN:+ --cacert caddy-local-root.crt}"
echo
echo " Wersja F2: panel + API agentów (enrollment, mTLS, heartbeat, inventory). Telemetria Event Log (F3), Nakivo (F4), Windows Update/restore/OTA (F5) — w kolejnych wersjach."
