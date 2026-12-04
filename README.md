# Ar-Net Control Panel 0.5.0 (podpisane komendy, OTA, sieć, WU, Nakivo, portal klienta)

Panel MSP do monitorowania bezpieczeństwa (Security Event Log), sieci (ping/TCP/SNMP), kopii zapasowych (Nakivo), aktualizacji Windows i planowania przywracania —  / Ar-Net.
Paczka instaluje **kompletny panel (frontend + backend + PostgreSQL + Caddy TLS) w Docker Compose** na **Ubuntu Server 22.04+ LTS (amd64)**.
Agent Windows (.NET 8) łączy się wyłącznie wychodząco po mTLS (:8443); komendy są podpisywane ECDSA P-256.
Administrator tworzy **klientów i oddziały** oraz loginy klientów z **podglądem** tylko ich danych. Poza zakresem: inwentaryzacja oprogramowania i zdalne wsparcie (RMM).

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
# 2. Na komputerze Windows (PowerShell jako Administrator), w rozpakowanym agent-windows\dist\ArNetAgent-*-win-x64.zip
#    (build: agent-windows/scripts/build.ps1 — wersja z csproj, obecnie 0.5.0):
powershell -ExecutionPolicy Bypass -File .\Install-ArNetAgent.ps1 -ServerUrl https://panel.firma.pl:8443 -EnrollToken arnet-enr-XXXX
#    (TLS internal: dodaj -ServerCaFile .\caddy-local-root.crt -ServerPin <pin z końca install.sh>)
# 3. Agent pojawia się w panelu (Agenci) w ciągu ~1 minuty; heartbeat co 60 s; „Odwołaj” blokuje go natychmiast.
# 4. (opcjonalnie) Panel → Agenci → Oddział — przypisz host do oddziału klienta.
```

## Portal klienta (podgląd)

1. Panel (admin) → **Ustawienia → Klienci i oddziały** → dodaj klienta, oddział, login klienta.
2. Przekaż klientowi e-mail + hasło jednorazowe (bezpiecznym kanałem).
3. Klient loguje się jak operator MSP (TOTP + zmiana hasła), widzi tylko dane swojego klienta (opcjonalnie jednego oddziału): przegląd, agenci, sieć, zdarzenia, kopie, brakujące KB.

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
| `agent-windows/` | agent Windows (.NET 8 Worker Service): źródła, testy xUnit, skrypty instalacji, projekt MSI (WiX v5); build ZIP przez `scripts/build.ps1` (wersja 0.5.0; niepodpisany Authenticode — docs/AGENT-F2.md §7) |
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

## Zmiany w 0.5.0

Patrz **CHANGELOG.md**. Skrót: podpisane komendy ECDSA, OTA canary/rollback, monitoring sieci, WU dispatch, Nakivo sync, raporty/powiadomienia, **portal klienta (oddziały + login z podglądem)**.
