# Instalacja — Ar-Net Control Panel 0.5.0

**Podręcznik produktowy (onboarding):** [docs/INSTALL-GUIDE.md](docs/INSTALL-GUIDE.md) · indeks: [docs/README.md](docs/README.md).

Domyślny i zalecany sposób wdrożenia to **Docker Compose** (instaluje go `install.sh`). Wariant natywny (systemd) — Załącznik A.

## 1. Wymagania

- Ubuntu Server **22.04+ LTS amd64** — przetestowane założenie: **22.04 / 24.04 / 26.04** (inne wydania Ubuntu ≥ 22.04 i inne systemy: instalator ostrzega i pyta o zgodę), dostęp root (`sudo`).
- PostgreSQL 16 i Caddy 2 zawsze z obrazów Docker (`postgres:16`, `caddy:2`) — wersja PostgreSQL z apt danego wydania Ubuntu (14 na 22.04, 16 na 24.04) **nie ma znaczenia**.
- Docker: oficjalne repozytorium `download.docker.com` (gałęzie jammy/noble/…); gdy dla nowego wydania gałąź jeszcze nie istnieje, instalator automatycznie użyje pakietów Ubuntu (`docker.io` + `docker-compose-v2`).
- 2 vCPU, 2 GB RAM, 20 GB dysku (+ miejsce na kopie w `/opt/arnet/backups`).
- Dostęp do Internetu podczas instalacji (pakiety Ubuntu, `download.docker.com`, obrazy `postgres:16`, `caddy:2`, `golang:1.26`, `gcr.io/distroless/static-debian12`).
- Porty: **443/tcp** (panel), **80/tcp** (tylko przekierowanie / Let's Encrypt), **9443/tcp** (API agentów, mTLS — od 0.2.0; legacy **8443** nadal wspierane).
- Stały adres IP, z którego będziesz administrować (allowlist).

## 2. Instalacja

```bash
unzip ar-net-control-panel-ubuntu.zip && cd ar-net-control-panel
sha256sum -c checksums.sha256           # instalator i tak sprawdza to automatycznie
sudo ./install.sh                       # tryb interaktywny
```

lub nieinteraktywnie:

```bash
sudo ./install.sh --yes \
  --domain panel.ar-net.info \
  --admin-email admin@ar-net.info \
  --allow "203.0.113.10/32,198.51.100.0/24" \
  --agent-allow "198.51.100.0/24" \
  --tls acme --acme-email it@ar-net.info \
  --firewall
```

### Opcje

| Flaga | Zmienna | Opis |
|---|---|---|
| `--domain` | `ARNET_DOMAIN` | domena lub IP panelu |
| `--admin-email` | `ARNET_ADMIN_EMAIL` | login pierwszego administratora |
| `--allow` | `ARNET_ALLOWLIST_CIDRS` | **wymagane** — adresy/CIDR z dostępem do panelu (max /8 IPv4, /16 IPv6). Domyślnie proponowany jest adres Twojej sesji SSH |
| `--agent-allow` | `ARNET_AGENT_ALLOWLIST_CIDRS` | adresy agentów (port 9443; legacy 8443) |
| `--tls internal\|acme\|custom` | `ARNET_TLS_MODE` | patrz §4 |
| `--acme-email` | `ARNET_ACME_EMAIL` | e-mail Let's Encrypt |
| `--prebuilt` / `--build-from-source` | `ARNET_BUILD_MODE` | binarka z paczki / kompilacja w Dockerze (domyślnie, z automatycznym fallbackiem na prebuilt) |
| `--demo` | `ARNET_DEMO_DATA=true` | dane przykładowe (klienci „DEMO …”) |
| `--firewall` | `ARNET_FIREWALL=yes` | filtr iptables DOCKER-USER (§6) |
| `--no-backup-timer` | `ARNET_BACKUP_TIMER=no` | bez codziennego backupu |
| `--docker-from-ubuntu` | `ARNET_DOCKER_SOURCE=ubuntu` | Docker z pakietu `docker.io` zamiast repozytorium Docker Inc. |
| `--yes` | `ARNET_ASSUME_YES=yes` | bez pytań |

### Co robi instalator (kolejno)

1. Sprawdza system (Ubuntu 22.04 / 24.04 / 26.04, amd64, root), sumy kontrolne paczki, poprawność CIDR-ów.
2. Instaluje pakiety (`ca-certificates curl openssl gnupg tzdata`) oraz **Docker Engine + Compose plugin** (oficjalne repozytorium, klucz GPG).
3. Kopiuje pliki do **`/opt/arnet`**, instaluje `arnetctl` w `/usr/local/sbin`.
4. Generuje sekrety (tylko jeśli nie istnieją) w `/opt/arnet/secrets/` — hasła PostgreSQL (`arnet_owner`, `arnet_app`), `master_key` (AES-256, szyfruje sekrety TOTP i hasło Nakivo), `backup_passphrase`, **CA agentów** (`secrets/agent_ca.key` + `pki/agent-ca.pem`, ECDSA P-256, 10 lat), **klucz podpisu komend** (`secrets/command_sign.key`, ECDSA P-256). Uprawnienia 0400/0440.
5. Zapisuje `/opt/arnet/.env` (0600) i renderuje `Caddyfile` (TLS + zewnętrzna allowlist).
6. Buduje obraz `arnet-server` (multi-stage: Go → distroless/static, SPA wbudowane w binarkę), pobiera `postgres:16` i `caddy:2`.
7. Uruchamia `db` → `server` (migracje bazy wykonywane automatycznie, uprawnienia roli aplikacyjnej) → `caddy`, czeka na healthcheck.
8. Tworzy pierwszego administratora i **wyświetla hasło jednorazowe tylko na terminalu** (nie trafia do logu).
9. Opcjonalnie: filtr DOCKER-USER, codzienny backup (systemd timer 02:30).
10. Wyświetla podsumowanie: URL, odcisk certyfikatu CA (tryb internal), **pin TLS dla agentów** (`ARNET_AGENT_SERVER_PIN`), logi, backup.

Instalator jest **idempotentny** — ponowne uruchomienie (np. z nową paczką) aktualizuje obraz i konfigurację, zachowując sekrety, bazę i użytkowników. Admin nie jest tworzony ponownie.

Log instalacji: `/var/log/arnet-install.log`.

## 3. Pierwsze logowanie

1. Otwórz `https://DOMENA` z adresu z allowlisty (spoza listy: **403**).
2. Login = e-mail administratora, hasło jednorazowe z końca instalacji.
3. **Obowiązkowa konfiguracja TOTP** — zeskanuj kod QR (Google Authenticator, Microsoft Authenticator, Aegis, 1Password…), wpisz kod.
4. Zapisz **10 kodów odzyskiwania** (pokazywane raz).
5. Ustaw nowe hasło (min. 12 znaków). Dopiero wtedy panel odblokowuje pozostałe funkcje.

Zgubione hasło lub telefon (break-glass, z konsoli serwera):

```bash
sudo arnetctl admin reset-password --email admin@firma.pl --force   # nowe hasło jednorazowe (wymaga --force)
sudo arnetctl admin reset-mfa --email admin@firma.pl        # ponowna rejestracja TOTP
sudo arnetctl admin unlock --email admin@firma.pl           # zdjęcie blokady po 5 błędach
sudo arnetctl allowlist add --cidr 203.0.113.50/32 --desc "awaryjnie"   # gdy zablokujesz się allowlistą
```

## 4. Tryby TLS

| Tryb | Kiedy | Uwagi |
|---|---|---|
| `internal` (domyślny) | sieć wewnętrzna / adres IP / brak publicznego DNS | Caddy generuje własne CA. Zaimportuj `/opt/arnet/caddy-local-root.crt` do zaufanych głównych urzędów (instalator wypisuje odcisk SHA-256 — porównaj!) |
| `acme` | publiczna domena | Let's Encrypt (HTTP-01) — port 80 musi być osiągalny z Internetu |
| `custom` | certyfikat firmowy | umieść `cert.pem` (pełny łańcuch) i `key.pem` w `/opt/arnet/tls/`, potem `sudo arnetctl restart caddy` |

Panel (443): tylko **TLS 1.3**, HSTS, nagłówki CSP / X-Frame-Options / Referrer-Policy. API agentów (9443, legacy 8443): **TLS 1.2+** (Windows Server 2019 / Windows 10 nie mają TLS 1.3 w SChannel) + mTLS.

Bez domeny (testy): `--domain 10.0.0.5` (IP serwera) lub `--domain localhost`, `--tls internal`. Dla adresu IP instalator dodaje w Caddy `default_sni`, żeby mTLS działał także bez SNI.

Domena **i** IP jednocześnie: `--domain panel.firma.local --domain-alias 192.168.2.9` (lub `ARNET_DOMAIN_ALIASES` w `.env`). Przy samej nazwie hosta instalator domyślnie dopisuje pierwszy adres LAN jako alias — panel otwiera się też przez `https://<IP>/` (ten sam cert wewnętrzny Caddy; zaimportuj `caddy-local-root.crt`).

## 5. Allowlist — dwie warstwy

1. **Caddy** (zewnętrzna) — CIDR-y z instalacji (`ARNET_ALLOWLIST_CIDRS` w `/opt/arnet/.env`). Zmiana: edytuj `.env` i uruchom ponownie `sudo ./install.sh` (re-render Caddyfile) lub zmień ręcznie `/opt/arnet/Caddyfile` + `sudo arnetctl restart caddy`.
2. **Aplikacja** (wewnętrzna) — *Ustawienia → Allowlist* w panelu (wymaga TOTP; ochrona przed odcięciem własnego adresu). Domyślnie **odmowa** (fail-closed): pusta lista / błąd bazy = brak dostępu.

Adres musi być dozwolony **w obu warstwach**.

## 6. Firewall — UWAGA na Docker

**Docker publikuje porty z pominięciem łańcucha INPUT** — reguły `ufw` / `nftables input` NIE chronią portów 443/9443/8443 kontenerów. Ochrona w paczce:

- allowlist w Caddy (403) + allowlist aplikacji (zawsze aktywne),
- opcjonalnie `--firewall`: usługa `arnet-firewall.service` dodaje do łańcucha **DOCKER-USER** regułę: 443 tylko z `ARNET_ALLOWLIST_CIDRS`, 9443/8443 tylko z `ARNET_AGENT_ALLOWLIST_CIDRS` (port 80 otwarty dla ACME/redirect). Status: `sudo arnetctl firewall status`, wyłączenie: `sudo arnetctl firewall remove`.

**SSH nigdy nie jest modyfikowany** przez instalator. Jeśli używasz `ufw` dla SSH — skonfiguruj go niezależnie.

## 7. Kopie zapasowe i odtwarzanie

- Codziennie 02:30 (`arnet-backup.timer`): `pg_dump -Fc` + `.env`, `Caddyfile`, `master_key`, **CA agentów** → archiwum szyfrowane `openssl aes-256-cbc -pbkdf2 -iter 300000` → `/opt/arnet/backups/arnet-RRRRMMDD-HHMMSS.tar.enc`, retencja 14 dni (`ARNET_BACKUP_KEEP_DAYS`).
- Ręcznie: `sudo arnetctl backup`.
- **Klucz kopii** `/opt/arnet/secrets/backup_passphrase` przechowuj **poza serwerem** (sejf haseł) — bez niego kopia jest bezużyteczna.
- Kopiuj archiwa poza serwer (np. repozytorium Nakivo / S3 immutable).

Odtworzenie (ten sam lub nowy serwer po `install.sh`):

```bash
sudo cp backup_passphrase /opt/arnet/secrets/backup_passphrase   # nowy serwer
sudo arnetctl restore /ścieżka/arnet-20261103-023000.tar.enc   # wymaga wpisania PRZYWRÓĆ
```

Skrypt weryfikuje sumę kontrolną, zastępuje bazę, przywraca `master_key` i sprawdza łańcuch audytu.

## 8. Obsługa — `arnetctl`

| Polecenie | Opis |
|---|---|
| `arnetctl status` / `logs [usługa]` | stan / logi (`server`, `caddy`, `db`) |
| `arnetctl start\|stop\|restart [usługa]` | sterowanie |
| `arnetctl admin create --email E --role admin\|operator\|readonly` | nowy użytkownik (hasło jednorazowe) |
| `arnetctl admin list\|reset-password\|reset-mfa\|unlock` | zarządzanie kontami |
| `arnetctl allowlist list\|add` | allowlist (break-glass) |
| `arnetctl audit-verify` | weryfikacja łańcucha hashy audytu |
| `arnetctl backup` / `restore PLIK` | kopie |
| `arnetctl firewall status\|apply\|remove` | filtr DOCKER-USER |
| `arnetctl agent token --tenant SLUG [--ttl 24]` | token rejestracji agenta (alternatywa dla panelu; audyt) |
| `arnetctl agent list` / `agent revoke --id UUID` | agenci / odwołanie z konsoli |
| `arnetctl agent-ca` / `server-pin` | dane CA agentów / pin TLS serwera dla agentów |
| `arnetctl psql` | konsola bazy (właściciel) |

Lokalizacje: aplikacja `/opt/arnet`, dane — wolumeny Docker `arnet_db_data`, `arnet_caddy_data`, `arnet_caddy_config`; logi — `sudo arnetctl logs` (sterownik json-file, rotacja 5×20 MB), log instalacji `/var/log/arnet-install.log`.

## 9. Aktualizacja i deinstalacja

```bash
unzip ar-net-control-panel-ubuntu-NOWA.zip && cd ar-net-control-panel && sudo ./install.sh --yes
sudo ./uninstall.sh            # usuwa kontenery i usługi, ZOSTAWIA dane i sekrety (wpisz USUŃ)
sudo ./uninstall.sh --purge    # usuwa także bazę, sekrety i kopie (podwójne potwierdzenie)
```

## 10. Agenci Windows (F2)

1. Instalacja/aktualizacja z `--agent-allow "CIDR,…"` (adresy, z których łączą się agenci; bez tego port 9443/8443 odpowiada 403). Można też: *Ustawienia → Allowlist → zakres „agent”* **i** ponownie `install.sh --agent-allow …` (warstwa Caddy).
2. Token: panel → *Agenci → Tokeny rejestracji* (TOTP) albo `sudo arnetctl agent token --tenant default`.
3. Windows: `Install-ArNetAgent.ps1 -ServerUrl https://HOST:9443 -EnrollToken arnet-enr-…` (+ `-ServerCaFile caddy-local-root.crt -ServerPin PIN` w trybie TLS internal). Pełny opis: `agent-windows/README.md`, model PKI/mTLS i testy: `docs/AGENT-F2.md`.
4. Test bez Windows: `tools/test-agent-enroll.sh --server https://HOST:9443 --token arnet-enr-… [--cacert caddy-local-root.crt]` — z komputera Linux, którego adres jest w allowliście agentów (uruchomiony na samym serwerze łączy się przez Docker i Caddy widzi adres bramki Docker).

Aktualizacja z 0.1.0: `sudo ./install.sh --yes` w katalogu nowej paczki — zachowuje dane, generuje CA agentów, wykonuje migrację `00003_agent_f2.sql`.

---

## Załącznik A — instalacja natywna (systemd, bez Dockera)

Dla środowisk, gdzie Docker jest niedozwolony. Pliki w `deploy/native/`.

```bash
sudo apt-get install -y postgresql-16 caddy nftables
sudo useradd --system --home /var/lib/arnet --shell /usr/sbin/nologin arnet
sudo install -m 0755 bin/arnet-server /usr/local/bin/arnet-server
sudo install -d -m 0750 -o root -g arnet /etc/arnet /etc/arnet/secrets
sudo sh -c 'umask 077; /usr/local/bin/arnet-server genkey > /etc/arnet/secrets/master.key'
# hasła DB do plików: /etc/arnet/secrets/db_app_password, /etc/arnet/secrets/db_owner_password (0400 root)
# PostgreSQL: rola właściciela (migracje) i aplikacyjna (bez DDL)
sudo -u postgres psql -c "CREATE ROLE arnet_owner LOGIN PASSWORD '***'" -c "CREATE ROLE arnet_app LOGIN PASSWORD '***'" -c "CREATE DATABASE arnet OWNER arnet_owner"
sudo install -m 0640 -g arnet deploy/native/arnet.env.example /etc/arnet/arnet.env   # uzupełnij DSN/hasła/CIDR
sudo install -m 0644 deploy/native/arnet-server.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now arnet-server
sudo env $(grep -v '^#' /etc/arnet/arnet.env | xargs) ARNET_MASTER_KEY_FILE=/etc/arnet/secrets/master.key \
     ARNET_DB_PASSWORD_FILE=/etc/arnet/secrets/db_app_password /usr/local/bin/arnet-server admin create --email admin@firma.pl
# CA agentów (F2):
sudo install -d -m 0755 /etc/arnet/pki
sudo openssl ecparam -name prime256v1 -genkey -noout -out /etc/arnet/secrets/agent_ca.key
sudo openssl req -x509 -new -key /etc/arnet/secrets/agent_ca.key -sha256 -days 3650 -subj "/O=Ar-Net/CN=Ar-Net Agent CA" \
     -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" -out /etc/arnet/pki/agent-ca.pem
sudo chown arnet /etc/arnet/secrets/agent_ca.key && sudo chmod 0400 /etc/arnet/secrets/agent_ca.key
# Caddy: na bazie deploy/native/Caddyfile.native.tmpl → /etc/caddy/Caddyfile
# nftables: deploy/nftables/arnet.nft (najpierw upewnij się, że reguła SSH pasuje do Twojej sieci!)
```

W wariancie natywnym nftables `input` działa normalnie (brak obejścia przez Docker). Usługa `arnet-server.service` ma pełny hardening systemd (`NoNewPrivileges`, `ProtectSystem=strict`, `LoadCredential=` dla klucza).
