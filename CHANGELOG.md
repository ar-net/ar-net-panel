# Changelog — Ar-Net Control Panel

## 0.4.2 — Zdalna aktualizacja agenta (self_update) (2026-11-18)

### Serwer
- `POST /api/v1/agents/{id}/update` (admin + TOTP) → kolejka komendy `self_update` z SHA-256 najnowszej paczki.
- Agent API: `GET /agent/v1/package`, `GET /agent/v1/package/download` (mTLS); `update-check` zwraca meta gdy jest nowsza wersja.
- Migracja `00004_self_update.sql` (typ komendy `self_update`).

### Agent Windows 0.4.2
- Obsługa `self_update` + helper `--apply-update` (stop usługi → kopia exe → start).

## 0.4.1 — Agent F3 telemetry (2026-11-18)

### Agent Windows
- Kolektor Security Event Log (4624/4625/4740/4672/4720/4732/1102) + System/Application Error/Critical, bookmark w `telemetry-cursors.json`, pierwsze uruchomienie: ostatnie 48 h.
- Skan WUA (pending KB) → `POST /agent/v1/telemetry` (panel: zdarzenia bezpieczeństwa + `missing_kb`).
- `modules_status.telemetry=ok`; wersja agenta **0.4.1**.

## 0.2.0 — F2: agent Windows + mTLS (2026-11-03)

### Serwer (Go)
- **API agentów `/agent/v1/*` zamiast 501**: `POST /enroll` (jednorazowy token + CSR → certyfikat), `POST /heartbeat`, `POST /inventory`,
  `GET /commands` (kolejka; pusta, dopóki panel nie zleci komend), `POST /commands/{id}/ack|result`, `POST /telemetry`
  (gzip, idempotentne po `batch_id`; zapis security_events / system_errors / snapshot patch_status), `POST /renew`,
  `GET /update-check` (F2: zawsze 204), `GET /update/{id}/artifact` (404) i `POST /update/{id}/result` (501) — OTA w F5.
- **PKI** (`internal/pki`): CA agentów ECDSA P-256, certyfikaty klienta 90 dni, `clientAuth`, SAN `urn:arnet:agent:{id}`,
  128-bitowy serial; polityka CSR (P-256/P-384 lub RSA ≥ 2048, poprawny podpis); tabela `agent_certs` (serial, SHA-256, ważność, revoke).
- **Odwołanie < 60 s**: backend przy każdym żądaniu sprawdza odcisk certyfikatu w bazie (bez cache). Panel „Odwołaj” / `arnetctl agent revoke`
  unieważnia wszystkie certyfikaty agenta i anuluje jego komendy.
- Wykrywanie offline co 30 s: 3 brakujące heartbeaty → status `offline` + alert `agent_offline` (zamykany automatycznie po powrocie).
- Ponowna instalacja na tym samym komputerze (MachineGuid) odwołuje poprzedni wpis agenta.
- Panel: szczegóły agenta (inwentaryzacja, certyfikaty, komendy) `GET /api/v1/agents/{id}`; polecenia instalacji agenta po wygenerowaniu tokenu.
- CLI: `arnet-server agent token|list|revoke`, `arnet-server pki init-ca|show`.
- Migracja `00003_agent_f2.sql`: `agent_certs`, `agent_inventory`, `commands`, `system_errors`, `telemetry_batches`, nowe kolumny `agents`.
- Testy: `internal/pki` (unit), `internal/api/agent_e2e_test.go` (prawdziwy mTLS + PostgreSQL: enroll, ponowne użycie tokenu, heartbeat,
  inventory, komendy, telemetria gzip + duplikat, renew, obcy CA, podszywanie nagłówka, offline/online, revoke, re-enroll, wygasły token).

### Caddy / Compose / instalator
- Port 8443: `client_auth { mode verify_if_given; trust_pool file /etc/arnet/pki/agent-ca.pem }`, bez certyfikatu dostępny tylko `/agent/v1/enroll`
  (inaczej 401 JSON), przekazanie `X-Arnet-Client-Cert-Fingerprint`/`-Serial` (zawsze nadpisywane), TLS 1.2+ (Windows Server 2019 / Windows 10).
- Tryb „bez domeny” (adres IP): `default_sni` + `strict_sni_host insecure_off` na :8443 — mTLS działa także bez SNI (zweryfikowane z Caddy 2.11).
- `install.sh`: **Ubuntu 22.04 / 24.04 / 26.04** (inne wydania — ostrzeżenie + pytanie), automatyczny fallback na pakiety Docker z Ubuntu, gdy
  download.docker.com nie ma gałęzi danego wydania; generowanie CA agentów; pin TLS serwera dla agentów (`ARNET_AGENT_SERVER_PIN`); podsumowanie F2.
- Docker secrets `agent_ca_key`, `agent_ca_cert`; backup/restore obejmuje CA agentów; `arnetctl agent …`, `agent-ca`, `server-pin`.
- `tools/test-agent-enroll.sh` — symulator agenta (openssl + curl + python3).

### Agent Windows (`agent-windows/`)
- .NET 8 Worker Service (`ArNetAgent.exe`, usługa `ArNetAgent`), self-contained single-file win-x64.
- Rejestracja `SERVER_URL` + `ENROLL_TOKEN` (token usuwany po udanej rejestracji), klucz ECDSA P-256 nieeksportowalny w CNG (TPM 2.0 gdy dostępny),
  certyfikat w `LocalMachine\My`; mTLS wychodzący do :8443; heartbeat co 60 s (±10 s), inwentaryzacja przy starcie i co 6 h, pull komend,
  odnowienie certyfikatu 14 dni przed wygaśnięciem, stan „odwołany” = zatrzymanie wszystkich operacji; brak portów nasłuchujących.
- Weryfikacja serwera: własne CA (`ServerCaFile`) i/lub pin SPKI SHA-256 (`ServerPin`), bez trybu „akceptuj wszystko”.
- `Install-ArNetAgent.ps1` / `Uninstall-ArNetAgent.ps1`, `scripts/build.sh` (Linux), `scripts/build.ps1` (Windows: + Authenticode + MSI),
  projekt MSI WiX v5 (`installer/`), testy xUnit.

### Nadal poza zakresem (TODO)
- F3 (częściowo w 0.4.1): reguły anomalii / alerty brute-force po stronie serwera z telemetrii na żywo.
- F4: Nakivo live API. F5: podpisane komendy Ed25519, WUA install, restore, OTA (manifest Ed25519, ArNet.Updater, rollout, rollback).
- Authenticode: build w paczce niepodpisany; MSI nie był budowany (WiX wymaga Windows).

## 0.1.0 — F1: fundament (2026-11-03)
- Docker Compose (PostgreSQL 16 + Go + SPA + Caddy), auth + TOTP, RBAC, CSRF, allowlist 2-warstwowa, audyt hash-chain, kopie, pełny UI.
