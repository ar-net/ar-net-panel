# Instrukcja instalacji — Ar-Net Control Panel

**Wersja:** panel ≥ 0.14.x · paczka Ubuntu (Docker Compose)  
**Odbiorca:** administrator MSP / DevOps wdrażający serwer panelu  
**Szczegóły flag i `arnetctl`:** [INSTALL.md](../INSTALL.md) (root repo)

---

## 1. Co instalujesz

Jedna paczka uruchamia komplet:

| Usługa | Rola | Port zewnętrzny |
|---|---|---|
| `caddy` | TLS, allowlist IP, reverse proxy | **443** (panel), **80** (redirect / ACME), **9443** (API agentów, mTLS; legacy **8443**) |
| `server` | Go API + SPA (distroless) | tylko sieć Docker |
| `db` | PostgreSQL 16 | tylko sieć Docker |

Katalog docelowy: `/opt/arnet`. Sterowanie: `arnetctl`.

---

## 2. Wymagania

- **OS:** Ubuntu Server **22.04+ LTS amd64** (przetestowane: 22.04 / 24.04 / 26.04)
- **Zasoby:** ≥ 2 vCPU, ≥ 2 GB RAM, ≥ 20 GB dysku (+ miejsce na `/opt/arnet/backups`)
- **Sieć:** stały adres IP do administracji; dostęp do Internetu w trakcie instalacji (obrazy Docker, opcjonalnie Let's Encrypt)
- **Porty:** 443, 80, 9443/tcp wolne (8443 opcjonalnie dla legacy)
- **Uprawnienia:** root (`sudo`)

PostgreSQL i Caddy pochodzą z obrazów Docker — lokalna wersja PostgreSQL z apt nie ma znaczenia.

---

## 3. Instalacja (zalecana: Docker Compose)

```bash
# 1. Skopiuj i rozpakuj paczkę
scp ar-net-control-panel-ubuntu.zip admin@SERWER:~
ssh admin@SERWER
sudo apt-get install -y unzip
unzip ar-net-control-panel-ubuntu.zip && cd ar-net-control-panel
sha256sum -c checksums.sha256   # opcjonalnie; instalator też sprawdza

# 2. Uruchom instalator
sudo ./install.sh --domain panel.firma.pl --admin-email admin@firma.pl \
  --allow "TWOJE.IP.PUBLICZNE/32" \
  --agent-allow "SIEĆ.KLIENTÓW/24" \
  --tls internal   # lub: acme | custom
```

**Zapisz hasło jednorazowe** administratora wyświetlone **na końcu** instalacji (tylko terminal, nie trafia do logu).

Dane demonstracyjne: dodaj `--demo`. Test bez domeny: `--domain IP.SERWERA` lub `--domain localhost`, `--tls internal`.

Pełna lista flag: [INSTALL.md](../INSTALL.md) §2.

### Co robi instalator (skrót)

1. Sprawdza system i sumy kontrolne  
2. Instaluje Docker Engine + Compose  
3. Kopiuje pliki do `/opt/arnet`, generuje sekrety (PostgreSQL, `master_key`, CA agentów, klucz podpisu komend, `backup_passphrase`)  
4. Renderuje Caddyfile (TLS + allowlist)  
5. Buduje/uruchamia kontenery, migracje DB  
6. Tworzy pierwszego admina + hasło jednorazowe  
7. Opcjonalnie: filtr `DOCKER-USER` (`--firewall`), timer backupu  

Instalator jest **idempotentny** — ponowne uruchomienie aktualizuje obraz/konfigurację, zachowując sekrety i bazę.

Log: `/var/log/arnet-install.log`.

---

## 4. TLS / Caddy

| Tryb (`--tls`) | Kiedy | Uwagi |
|---|---|---|
| `internal` (domyślny) | sieć lokalna / IP / brak publicznego DNS | Caddy generuje własne CA. Zaimportuj `/opt/arnet/caddy-local-root.crt` na stacjach adminów. Pin SPKI: `sudo arnetctl server-pin` |
| `acme` | publiczna domena | Let's Encrypt (HTTP-01) — port **80** musi być osiągalny z Internetu |
| `custom` | certyfikat firmowy | `cert.pem` + `key.pem` w `/opt/arnet/tls/`, potem `sudo arnetctl restart caddy` |

- Panel (**443**): tylko **TLS 1.3**, HSTS, CSP.  
- API agentów (**9443**, legacy **8443**): **TLS 1.2+** (zgodność ze SChannel Windows 10 / Server 2019) + **mTLS**.

Domena + IP jednocześnie: `--domain panel.firma.local --domain-alias 192.168.2.9`.

---

## 5. Pierwsze logowanie

1. Otwórz `https://DOMENA` **z adresu z allowlisty** (spoza listy → **403**).  
2. Login = e-mail z `--admin-email`, hasło jednorazowe z instalacji.  
3. **Obowiązkowa konfiguracja TOTP** — zeskanuj QR (Authenticator / Aegis / 1Password…).  
4. Zapisz **10 kodów odzyskiwania** (pokazywane raz).  
5. Ustaw nowe hasło (**min. 12 znaków**). Dopiero wtedy panel odblokowuje funkcje.

### Break-glass (konsola serwera)

```bash
sudo arnetctl admin reset-password --email admin@firma.pl --force
sudo arnetctl admin reset-mfa --email admin@firma.pl
sudo arnetctl admin unlock --email admin@firma.pl
sudo arnetctl allowlist add --cidr 203.0.113.50/32 --desc "awaryjnie"
```

---

## 6. Allowlista IP — dwie warstwy

| Warstwa | Gdzie | Zakres |
|---|---|---|
| **Caddy** | `ARNET_ALLOWLIST_CIDRS` / `ARNET_AGENT_ALLOWLIST_CIDRS` w `/opt/arnet/.env` | Panel (443) vs agenci (9443/8443) |
| **Aplikacja** | *Ustawienia → Allowlist* w SPA (wymaga TOTP) | Fail-closed: pusta lista / błąd DB = odmowa |

Adres musi być dozwolony **w obu** warstwach. Prefiksy szersze niż `/8` (IPv4) / `/16` (IPv6) są odrzucane.

**Uwaga Docker:** opublikowane porty omijają łańcuch INPUT `ufw`/`nftables`. Zalecane `--firewall` (łańcuch `DOCKER-USER`) albo firewall w chmurze. SSH **nigdy** nie jest modyfikowany przez instalator.

---

## 7. MFA (TOTP)

- Obowiązkowe dla **każdego** konta panelu (`admin` / `operator` / `readonly` / `client`).  
- Sekret TOTP szyfrowany AES-256-GCM (`master_key`).  
- Operacje krytyczne (allowlist, tokeny, rotacja klucza licencji, odwołanie agenta…) wymagają **ponownego** kodu TOTP.  
- Blokada konta: 5 błędnych logowań → 15 min (+ alert).

Szczegóły: [SECURITY-GUIDE.md](SECURITY-GUIDE.md).

---

## 8. Po instalacji — checklist

- [ ] Zalogowano + TOTP + nowe hasło  
- [ ] Allowlista panelu ograniczona do VPN/biura  
- [ ] `--agent-allow` obejmuje sieci klientów (NAT)  
- [ ] `backup_passphrase` i kopia `master_key` **poza serwerem** (sejf)  
- [ ] Test: `sudo arnetctl status` · `sudo arnetctl backup`  
- [ ] Utworzono pierwszego klienta i klucz `AR-…` → [AGENT-INSTALL.md](AGENT-INSTALL.md)  
- [ ] (Opcjonalnie) SMTP w `#/powiadomienia`

---

## 9. Aktualizacja / deinstalacja

```bash
# Aktualizacja — w katalogu nowej paczki
sudo ./install.sh --yes

# Deinstalacja (dane zostają)
sudo ./uninstall.sh            # wpisz USUŃ

# Pełne usunięcie
sudo ./uninstall.sh --purge    # podwójne potwierdzenie
```

---

## 10. Wariant natywny (bez Dockera)

Dla środowisk, gdzie Docker jest niedozwolony — Załącznik A w [INSTALL.md](../INSTALL.md) (`deploy/native/`). Wymaga ręcznej konfiguracji PostgreSQL 16, Caddy, CA agentów i systemd.

---

## Out of scope (instalacja)

- HA multi-node / automatyczny failover DB — nie w paczce Compose  
- SSO (Entra ID) / WebAuthn — w planie (patrz SECURITY.md)  
- Automatyczne wystawianie Authenticode dla MSI w CI Linuksa — MSI buduje się na Windows (`agent-windows/scripts/build.ps1`)
