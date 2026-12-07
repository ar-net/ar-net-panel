# Ar-Net Control Panel — Changelog

Najnowsze wpisy na górze. Aktualizuj ten plik przy każdym wdrożeniu funkcji (panel lub agent).

## 2026-12-07

### Feature
- Biblioteka skryptów jak Axence (Remote PowerShell / remote cmd): builtins + `script_library` per tenant, komenda `run_script`, UI Computers → Skrypty; migracja 00039; docs/SCRIPTS.md.
- Axence power actions: Restart / Shutdown hosta + Wake-on-LAN (magic packet); alert corrective `reboot_host`/`shutdown_host`; agent 0.11.1.
- Axence service_control + write_event_log; Assets CSV + seed software_patterns; HelpDesk skrzynki IMAP + mail ingest → ticket; agent 0.11.2 / migracja 00040.
- Pełny audyt parity Axence (81 funkcji, 6 modułów): docs/AXENCE-AUDIT.md + odświeżona FEATURE-MATRIX.
- Nawigacja SaaS: 6 modułów Axence + HelpDesk w jednej pozycji; role admin MSP / operator / admin klienta; pasek kontekstu tenanta.
- Users: wymuszenie wyboru klienta (Atlas), zakres dat + CSV ze scope na zakładkach Activity; izolacja DELETE/collect/branch-policy/productivity.
- Partial: Firefox places WWW, SMART FailurePredictData, Uninstall vendor keys, bandwidth top-PID, WFP także na static exact — agent ≥ 0.10.27; panel ≥ 0.10.20; migracja 00037.
- WWW History: Opera / Opera GX / Vivaldi / Chrome Beta; CSV kont hosta; digest produktywności z top kontami; revision dynamic WWW uwzględnia okno schedule — agent ≥ 0.10.28.
- WWW/blokady: Chromium `visit_duration`, Arc/Yandex, WFP static suffix, Thunderbird headers; FEATURE-MATRIX Partial→OK (DPI/MITM/`*.*` = Out) — agent ≥ 0.10.29; fix składni SPA bandwidth.
- Raporty CSV honorują `windows_accounts` (rola client) oraz `X-ArNet-Tenant`.

## 2026-12-06

### Feature
- Publiczna dokumentacja produktu i changelog bez logowania (`/dokumentacja`, `/changelog`), theme PDC/Ar-Net, eksport PDF (druk).
- Blokady WWW: osobne kanały static (heartbeat) i dynamic (`GET /agent/v1/webfilter/dynamic`), matcher + cache CERT, integracja TCP/IP (WFP ALE / Firewall outbound IP) z przełącznikiem `tcpip_filter_enabled`, agent ≥ 0.10.24.
- HTTPS strona blokady: poprawka Schannel (MachineKeySet liści CA), Firefox ImportEnterpriseRoots; static bez WFP RST na publicznym IP — agent ≥ 0.10.25.
- Chrome/Edge: wyłączenie Secure DNS (DoH) przez policy przy egzekucji blokad — agent ≥ 0.10.26.
- Panel 0.10.19: embed publicznej `/dokumentacja` + `/changelog`, migracja `tcpip_filter_enabled` (00036).
- Dokumentacja: SNMP ifIn/ifOut i kiosk MSI oznaczone jako wdrożone (FEATURE-MATRIX).
- Blokady WWW: listy static/dynamic (CERT.pl), strona blokady HTTP/HTTPS + lokalny CA, wildcards `*.domena` (NRPT + hosts IPv4/::1), agent ≥ 0.10.23.
- Users → Naruszenia blokad (WWW/app) + event `block_violation`, agent ≥ 0.10.22.
- Priorytet list static przed CERT przy limicie wzorców do agenta (naprawa znikania `*.ar-net.info`).
- OTA agentów do 0.10.24 (MAPY, STRAŻ).

### Fix
- MAPY: OTA Access denied na `update-publisher.pem` (ACL Program Files) — naprawione w ścieżce klucza ≥ 0.10.20 + ręczna naprawa hosta.
- Apex domeny przy `*.suffix` omijany przez AAAA/IPv6 — NRPT FQDN + `::1` w hosts (0.10.23).
- CERT 100k nie ścina już reguł admina w heartbeat (static-only + dynamic sync).

## 2026-12-05

### Feature
- Listy WWW static/dynamic, LAN block page, OTA status wariant B, agent 0.10.17+.
- Activity per konto Windows, Chromium history, compliance KPIs.
- DataGuard UI per oddział/mapa, live metrics.

### Fix
- Hang panelu (błąd składni app.js).
- Mojibake kont Windows (UTF-16 / SanitizeAccountToken).
