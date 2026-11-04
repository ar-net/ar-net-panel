# Ar-Net Control Panel 0.2.0 (F2 — agent Windows + mTLS)

Panel MSP do monitorowania bezpieczeństwa (Security Event Log), kopii zapasowych (Nakivo), aktualizacji Windows i planowania przywracania —  / Ar-Net.
Paczka instaluje **kompletny panel (frontend + backend + PostgreSQL + Caddy TLS) w Docker Compose** na **Ubuntu Server 22.04+ LTS (amd64)** — przetestowane założenie: 22.04 / 24.04 / 26.04 (PostgreSQL 16 i Caddy zawsze z obrazów Docker, niezależnie od wersji Ubuntu).
Od wersji 0.2.0 zawiera także **agenta Windows** (.NET 8) z rejestracją tokenem i kanałem mTLS na porcie 8443.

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

## Agent Windows w 3 krokach (F2)

```powershell
# 1. Panel → Agenci → „Generuj token” (TOTP) — skopiuj token arnet-enr-… (ważny ≤ 24 h, jednorazowy)
# 2. Na komputerze Windows (PowerShell jako Administrator), w rozpakowanym agent-windows\dist\ArNetAgent-0.2.0-win-x64.zip:
powershell -ExecutionPolicy Bypass -File .\Install-ArNetAgent.ps1 -ServerUrl https://panel.firma.pl:8443 -EnrollToken arnet-enr-XXXX
#    (TLS internal: dodaj -ServerCaFile .\caddy-local-root.crt -ServerPin <pin z końca install.sh>)
# 3. Agent pojawia się w panelu (Agenci) w ciągu ~1 minuty; heartbeat co 60 s; „Odwołaj” blokuje go natychmiast.
```

Test bez Windows (openssl + curl, z komputera Linux w allowliście agentów): `tools/test-agent-enroll.sh --server https://HOST:8443 --token arnet-enr-… --cacert caddy-local-root.crt`.
Szczegóły: **docs/AGENT-F2.md**, **agent-windows/README.md**.

## Co zawiera paczka

| Ścieżka | Opis |
|---|---|
| `install.sh`, `uninstall.sh` | instalator / deinstalator (Docker Compose, domyślnie) |
| `compose.yaml`, `Dockerfile` | usługi `db` (postgres:16), `server` (Go, distroless, SPA wbudowane), `caddy` (caddy:2, TLS) |
| `bin/arnet-server` | zweryfikowana statyczna binarka linux/amd64 (fallback, gdy kompilacja w Dockerze się nie uda) |
| `src/server/` | pełne źródła Go + `vendor/` (kompilacja offline w multi-stage Dockerfile) |
| `deploy/` | Caddyfile, skrypty (`arnetctl`, backup, restore), systemd timer, filtr DOCKER-USER, wariant natywny |
| `docs/` | architektura, zakres faz, mapowanie zgodności |
| `agent-windows/` | agent Windows (.NET 8 Worker Service): źródła, testy xUnit, skrypty instalacji, projekt MSI (WiX v5), **gotowy build `dist/ArNetAgent-0.2.0-win-x64.zip`** (niepodpisany — patrz docs/AGENT-F2.md §7) |
| `tools/test-agent-enroll.sh` | symulator agenta (openssl + curl): enroll → heartbeat → inventory → komendy → telemetria |
| `CHANGELOG.md` | zmiany wersji |
| `INSTALL.md`, `SECURITY.md` | pełna instrukcja i model bezpieczeństwa |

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

## Zmiany w 0.2.0 (F2)

Patrz **CHANGELOG.md**. Skrót: prawdziwe API agentów `/agent/v1/*` (enroll, heartbeat, inventory, commands, telemetry, renew, update-check), CA agentów (ECDSA P-256, certyfikaty 90 dni, SAN `urn:arnet:agent:{id}`), Caddy mTLS na 8443 (`verify_if_given`), odwołanie skuteczne od następnego żądania, wykrywanie offline (3 brakujące heartbeaty → alert), agent Windows .NET 8, instalator Ubuntu 22.04 / 24.04 / 26.04.
