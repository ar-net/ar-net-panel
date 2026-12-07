# Architektura i decyzje (ADR) — Ar-Net Control Panel 0.5.0

## Komponenty

```
Internet ──► :443 Caddy (TLS 1.3, allowlist #1) ──proxy (internal)──► server :8080 (Go, SPA, allowlist #2) ──backend (internal)──► PostgreSQL 16
            :9443/:8443 Caddy (agenci, mTLS verify_if_given, allowlist #1) ─X-Arnet-Client-Cert-Fingerprint─► server :8081 (Agent API /agent/v1, allowlist #2, revoke check)

Agent Windows (.NET 8, usługa ArNetAgent) ──wyłącznie wychodząco──► :9443   (legacy :8443; enroll bez certu → potem tylko mTLS)

worker (ten sam obraz, `arnet-server worker`) ──backend──► PostgreSQL
        Nakivo Director, harmonogram Windows Update, discovery/checki, alerty, raporty, restore
        Panel HTTP nie wykonuje tych pętli, gdy ARNET_WORKERS=external.
```

- **server** — jedna statyczna binarka Go (`chi`, `pgx`, `goose`), SPA (HTML/CSS/JS bez frameworka, bez zależności npm) osadzone przez `embed`. Migracje osadzone, wykonywane przy starcie przez rolę właściciela.
- **db** — PostgreSQL 16, role `arnet_owner` / `arnet_app`.
- **caddy** — TLS, nagłówki, zewnętrzna allowlist, przekazanie `X-Real-IP`.

## ADR

| # | Decyzja | Uzasadnienie |
|---|---|---|
| 1 | Docker Compose jako domyślne wdrożenie, natywny systemd jako alternatywa | powtarzalność, izolacja, prosta aktualizacja; wymaganie klienta |
| 2 | Go + embedded SPA (vanilla JS) | jedna binarka, brak łańcucha npm (mniejsza powierzchnia supply-chain), szybki start, distroless |
| 3 | Własna implementacja TOTP (RFC 6238) | ~100 linii, pełna kontrola nad replay protection, brak zależności |
| 4 | Audyt jako łańcuch hashy w PostgreSQL + triggery + uprawnienia | wykrywalność modyfikacji nawet przez DBA; weryfikacja offline |
| 5 | Allowlist w dwóch warstwach, fail-closed | błąd konfiguracji nie otwiera panelu |
| 6 | Rejestracja TOTP w przeglądarce przy 1. logowaniu (zamiast pliku z sekretem na serwerze) | sekret nigdy nie leży na dysku w postaci jawnej |
| 7 | Kompilacja w Dockerfile ze źródeł (`vendor/`) z fallbackiem na binarkę z paczki | audytowalność + działanie bez dostępu do proxy Go |
| 8 | Okno serwisowe i zasada czterech oczu walidowane w backendzie | UI nie jest granicą bezpieczeństwa |
| 9 | mTLS terminowany w Caddy, tożsamość = odcisk SHA-256 certyfikatu sprawdzany w bazie przy każdym żądaniu | revoke natychmiastowy bez CRL (Caddy nie obsługuje CRL); prosty i testowalny |
| 10 | CA agentów generowane przez instalator (openssl), klucz jako Docker secret | brak zależności od zewnętrznego PKI; rotacja opisana w docs/AGENT-F2.md |
| 11 | Agent .NET 8 self-contained single-file, kod wieloplatformowy (tryb deweloperski na Linuksie) | testy end-to-end bez Windows; na Windows klucz w CNG/TPM, nieeksportowalny |
| 12 | Usługa agenta jako LocalSystem w F2 | WUA (F5) wymaga uprawnień systemowych; rozdział na virtual account + uprzywilejowany updater — ADR-004 w F5 |
| 13 | Portal klienta: rola `client` + `tenant_id`/`branch_id` na użytkowniku i agencie | MSP tworzy oddziały i loginy; izolacja odczytu bez osobnej aplikacji |
| 14 | Podpis komend ECDSA P-256 (`command_sign.key`) + nonce | agent nie wykonuje niepodpisanych zleceń; rotacja klucza = nowy secret + restart |
| 15 | Integracje w osobnym procesie `arnet-server worker` | Nakivo, WU, sondy i alerty restartują się niezależnie od panelu HTTP; `ARNET_WORKERS=embed` zostawia je w `serve` (systemd / dev) |

## Fazy (stan wersji 0.5.0)

| Faza | Zakres | Stan |
|---|---|---|
| F1 | fundament: instalator, TLS, allowlist, auth + TOTP, RBAC, audyt, kopie panelu | **gotowe** |
| F1+ | pełny UI i API dla wszystkich widoków (dane z bazy / demo) | **gotowe** |
| F2 | agent Windows (.NET 8), enrollment, CA/PKI, mTLS 9443 (legacy 8443), heartbeat, inventory, revoke, renew, offline-alert | **gotowe** |
| F3 | telemetria Security Event Log z agentów + reguły alertów | telemetria z agentów gotowa; reguły anomalii — dalszy rozwój |
| F4 | konektor Nakivo (joby, punkty, RPO) | HTTP client + sync; weryfikacja ścieżek API vs Director przed produkcją |
| F5 | podpisane komendy, WU install, OTA canary/rollback | **gotowe w 0.5.0** (Authenticode nadal opcjonalne) |
| Sieć | discovery/ping/TCP/SNMP/mapa (sonda = agent Windows) | **gotowe (MVP)** |
| Portal klienta | klienci, oddziały, login `client` z podglądem | **gotowe (MVP)** |
| Inventory / Remote | HW/SW + remote HTML5 + Cloud Relay dial-out | **gotowe (0.13)** |
| Poza marketingiem | GPO na DC, Play listing, kernel MITM/DPI sniffer, pełny RFC 2578 | honesty — odpowiedniki w monorepo |
| F6/F7 | SIEM, SSO, WebAuthn | plan; raporty CSV/PDF + SMTP/webhook — MVP w 0.5.0 |
