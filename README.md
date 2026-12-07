# Ar-Net Control Panel

Panel MSP (Network, Inventory, Users/SmartTime, DataGuard, HelpDesk, Alarmy/Raporty).
 / Ar-Net: bezpieczeństwo (Event Log), sieć (PING/TCP/HTTP/SNMP OID), Inventory HW/SW, Activity użytkowników, DataGuard USB/file-audit, HelpDesk/KB, WU/OTA, Nakivo (read-only), portal klienta.

Paczka instaluje **kompletny panel (frontend + backend + PostgreSQL + Caddy TLS) w Docker Compose** na **Ubuntu Server 22.04+ LTS (amd64)**.
Agent Windows (.NET 8, ≥ **0.10.1**) łączy się wyłącznie wychodząco po mTLS (:9443); komendy ECDSA P-256.

**Dokumentacja (od zera):** [docs/README.md](docs/README.md) · [docs/USER-GUIDE.md](docs/USER-GUIDE.md) · [docs/INSTALL-GUIDE.md](docs/INSTALL-GUIDE.md) · [docs/AGENT-INSTALL.md](docs/AGENT-INSTALL.md) · [docs/ADMIN-GUIDE.md](docs/ADMIN-GUIDE.md) · [docs/HOWTO.md](docs/HOWTO.md) · [docs/SECURITY-GUIDE.md](docs/SECURITY-GUIDE.md)  
**Macierz / katalog:** [docs/FEATURE-MATRIX.md](docs/FEATURE-MATRIX.md) · [docs/FUNKCJE.md](docs/FUNKCJE.md) · [docs/FEATURE-AUDIT.md](docs/FEATURE-AUDIT.md) · [docs/FEATURE-GAP.md](docs/FEATURE-GAP.md) · [docs/PRODUKT.md](docs/PRODUKT.md)

## Instalacja w 5 krokach

```bash
# 1. Skopiuj ZIP na serwer i rozpakuj
scp ar-net-control-panel-ubuntu.zip admin@SERWER:~
ssh admin@SERWER
sudo apt-get install -y unzip && unzip ar-net-control-panel-ubuntu.zip && cd ar-net-control-panel

# 2. (opcjonalnie) sprawdź sumy kontrolne
sha256sum -c checksums.sha256

# 3. Uruchom instalator (pyta interaktywnie o brakujące parametry)
sudo ./install.sh --domain panel.firma.pl --admin-email admin@firma.pl \
     --allow "TWOJE.IP.PUBLICZNE/32" --agent-allow "SIEĆ.KLIENTÓW/24" --tls internal

# 4. Zapisz hasło jednorazowe administratora wyświetlone NA KOŃCU instalacji (pokazywane tylko raz)

# 5. Otwórz https://panel.firma.pl z adresu z allowlisty → zaloguj się → zeskanuj kod QR (TOTP)
#    → zapisz 10 kodów odzyskiwania → ustaw nowe hasło (min. 12 znaków)
```

Dane przykładowe na wszystkich ekranach (prezentacja): dodaj `--demo`. Bez domeny (testy): `--domain IP.SERWERA` lub `--domain localhost`.

## Agent Windows w 3 krokach

```powershell
# 1. Panel → O programie / Agenci → Podgląd klucza (TOTP) — skopiuj LICENSE_KEY klienta (AR-…)
#    (legacy: Agenci → Generuj token arnet-enr-…, ≤ 24 h, jednorazowy)
# 2a. MSI (zalecane) — CA osadzone; instalacja do C:\Program Files\ArNet\Agent:
msiexec /i ArNetAgent-x64.msi /qn SERVER_URL=https://panel.firma.pl:9443 LICENSE_KEY=AR-XXXXX-XXXXX-XXXXX-XXXXX
# 2b. albo ZIP + skrypt (Administrator), w rozpakowanym ArNetAgent-*-win-x64:
powershell -ExecutionPolicy Bypass -File .\Install-ArNetAgent.ps1 -ServerUrl https://panel.firma.pl:9443 -LicenseKey AR-XXXXX-XXXXX-XXXXX-XXXXX
# 3. Agent pojawia się w panelu w ciągu ~1 minuty; heartbeat co 60 s.
# Budowa: agent-windows/scripts/build.ps1 (ZIP+MSI) lub build.sh (ZIP na Linux).
# Pełna instrukcja: docs/AGENT-INSTALL.md
```

## Portal klienta (podgląd)

1. Panel (admin) → **Ustawienia → Klienci i oddziały** → dodaj klienta, oddział, login klienta.
2. Przekaż klientowi e-mail + hasło jednorazowe (bezpiecznym kanałem).
3. Klient loguje się jak operator MSP (TOTP + zmiana hasła), widzi tylko dane swojego klienta (opcjonalnie jednego oddziału): przegląd, agenci, sieć, zdarzenia, kopie, brakujące KB.

Test bez Windows (openssl + curl, z komputera Linux w allowliście agentów): `tools/test-agent-enroll.sh --server https://HOST:9443 --token arnet-enr-… --cacert caddy-local-root.crt`.
Szczegóły: **docs/AGENT-F2.md**, **agent-windows/README.md**.

## Co zawiera paczka

| Ścieżka | Opis |
|---|---|
| `install.sh`, `uninstall.sh` | instalator / deinstalator (Docker Compose, domyślnie) |
| `compose.yaml`, `Dockerfile` | usługi `db` (postgres:16), `server` (Go, distroless, SPA wbudowane), `caddy` (caddy:2, TLS) |
| `bin/arnet-server` | zweryfikowana statyczna binarka linux/amd64 (fallback, gdy kompilacja w Dockerze się nie uda) |
| `src/server/` | pełne źródła Go + `vendor/` (kompilacja offline w multi-stage Dockerfile) |
| `deploy/` | Caddyfile, skrypty (`arnetctl`, backup, restore), systemd timer, filtr DOCKER-USER, wariant natywny |
| `docs/` | podręczniki INSTALL/ADMIN/AGENT/HOWTO/SECURITY, FEATURE-MATRIX, FUNKCJE, PRODUKT, CHANGELOG, zgodność NIS2 |
| `agent-windows/` | agent Windows (.NET 8): ZIP + MSI (WiX v5 → Program Files\ArNet\Agent); Activity/DataGuard/Network; `scripts/build.ps1` / `build.sh` |
| `tools/test-agent-enroll.sh` | symulator agenta (openssl + curl): enroll → heartbeat → inventory → komendy → telemetria |
| `CHANGELOG.md` | zmiany wersji |
| `INSTALL.md`, `SECURITY.md` | pełna instrukcja i model bezpieczeństwa |
| `website/` | **osobny produkt** — strona marketingowa `ar-net.info` (statyczna, osobny serwer); **nie** w paczce panelu / Docker Compose |

## Codzienna obsługa

```bash
sudo arnetctl status            # stan kontenerów + wersja
sudo arnetctl logs server       # logi (JSON)
sudo arnetctl backup            # szyfrowana kopia teraz
sudo arnetctl audit-verify      # weryfikacja łańcucha hashy audytu
sudo arnetctl admin create --email jan@firma.pl --role operator
sudo arnetctl agent token --tenant default   # token rejestracji agenta z konsoli (audyt)
sudo arnetctl agent list                     # agenci: status, heartbeat
sudo arnetctl server-pin                     # pin TLS serwera dla agentów (tryb internal)
```

Szczegóły: **INSTALL.md**. Bezpieczeństwo i ograniczenia: **SECURITY.md**.

## Moduły (skrót)

| Moduł | Zakres Ar-Net |
|---|---|
| Network | Discovery, mapa, checki, SNMP v3/traps/Syslog, NetFlow/IPFIX/sFlow, MIB SMIv2 |
| Inventory | HW/SW, licencje (mega wzorce), MSI, WU, remote + Cloud Relay |
| Users / SmartTime | Czas, app, WWW+UIA, PAC/proxy/WFP, RSoP/LGPO, produktywność |
| HelpDesk | Tickety, SLA, KB, chat, komunikaty — izolacja per klient SaaS |
| DataGuard | USB, ACL (+ AD), file-audit, BitLocker/Firewall |
| Mobile | MDM light API + companion `agent-android/` |
| Skrypty | Biblioteka remote cmd/PowerShell · `docs/SCRIPTS.md` |
| Extra | Nakivo, MSP multi-tenant |

Szczegóły OK / Partial / Out: **docs/FEATURE-MATRIX.md** · katalog: **docs/FUNKCJE.md** · indeks: **docs/README.md**.

## Zmiany

Patrz **docs/CHANGELOG.md** (panel ≥ 0.14.2).
