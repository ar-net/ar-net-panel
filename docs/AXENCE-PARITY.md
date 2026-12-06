# Ar-Net Control Panel ↔ Axence nVision — macierz zgodności

Źródła analizy (oficjalna dokumentacja Axence):

- [Functionality of modules](https://manual.axence.net/nvision_modules.html)
- [Program overview](https://manual.axence.net/program_overview.html)
- [Funkcjonalność modułów (PL)](https://instrukcja.axence.net/nvision_modules.html)
- [Przegląd PL](https://axence.net/help/nVision17/pl/program_overview.html)

**Zakres produktu Ar-Net:** pełna kompatybilność operacyjna z modułami Network, Inventory, Users, DataGuard i SmartTime **bez** modułu HelpDesk.
**Agent docelowy:** ≥ **0.10.15** · Migracje goose: **00016–00031**.  
**Ostatnia fala:** listy WWW static/dynamic (CERT.pl), hosts sinkhole na LAN + HTML :80.

Statusy: **OK** = wdrożone · **Partial** = uproszczone / light · **Out** = poza zakresem (świadomie) · **HD** = wyłącznie HelpDesk (nie wdrażamy)

---

## 1. Network

| Funkcja Axence | Status | Implementacja Ar-Net |
|---|---|---|
| Skanowanie / discovery urządzeń i TCP/IP | OK | Discovery CIDR + probe agent / panel |
| Mapy sieci (interaktywne) | OK | Mapa lokalizacji, drag-drop, status |
| Oddziały / lokalizacje | OK | `network_sites` + CIDR + MSP branches |
| Wielu administratorów, RBAC, audyt | OK | Role admin/operator/client + audit chain |
| PING / TCP / HTTP | OK | Checki + scheduler |
| SNMP v1/2c counters | Partial | SNMP GET sysDescr/uptime/ifNumber + **snmp_oid** (check); bez trendów ifIn/ifOut |
| SNMP v3 | Out | — |
| WMI counters (CPU/RAM/disk live) | OK | Heartbeat `live_*_pct` + historia 24h / sparkline (≥ 0.10.7/00025) + alerty progów `live_*_high` (00026, domyślnie 90%) |
| Event Log / usługi Windows | OK | Security + System/Application Error/Critical (`/system-errors`, zakładka Logi) + inventory usług (snapshot) |
| Syslog / SNMP traps | Out | — |
| Port mapping switchy / NetFlow | Out | — |
| MIB compiler | Out | — |
| Alerty event→akcja, e-mail | OK | `alert_rules` + kanały SMTP/webhook (test-send, auth) |
| Raporty sieci | OK | `network_uptime` = % uptime 7 dni z `network_device_status_history` |

## 2. Inventory

| Funkcja Axence | Status | Implementacja Ar-Net |
|---|---|---|
| Lista aplikacji + Windows Update | OK | Inventory SW + WUA |
| Numery seryjne / klucze | Partial | HW S/N + Windows Product ID/OEM key (≥ 0.10.3) + Office/M365 partial (≥ 0.10.5); bez pełnych retail / Uninstall |
| Szczegóły HW (CPU, RAM, dyski…) | OK | Inventory collectors |
| SMART | Partial | `Win32_DiskDrive.Status` + `MSStorageDriver_FailurePredictStatus` (≥ 0.10.5); bez pełnych atrybutów vendor SMART |
| Udziały SMB | OK | `Win32_Share` w inventory (`shares`, agent ≥ 0.10.4) + UI Sprzęt |
| Konta lokalne | OK | Users / admins |
| Historia zmian HW/SW | OK | SW add/remove/**zmiana wersji** + MB/CPU/RAM/dyski + SMART status/predict_failure |
| Licencje / seats | OK | Seats vs substring; edycja seats/wzorca; opcjonalny `license_key` |
| Dystrybucja MSI/EXE | Partial | `deploy_msi` + upload/bulk katalogu operatorskiego; kiosk self-service — Missing |
| Baza wzorców oprogramowania | Out | — |
| Assets (ewidencja majątku, CSV, załączniki) | Out | — |
| Offline scanner / kody kreskowe / Android | Out | — |
| Skan plików użytkownika (multimedia/zip) | Out | — |
| Remote desktop | OK | HTML5 soft-KVM (nie HelpDesk ticket) |

## 3. Users + SmartTime

| Funkcja Axence | Status | Implementacja Ar-Net |
|---|---|---|
| Czas pracy / przerwy | OK | `activity_sessions` |
| Aplikacje (active/running, elevated) | OK | `activity_app_usage` |
| Blokowanie aplikacji | OK | `BlockEnforcer` (kill) + reguły |
| WWW (wizyty, czas) | Partial | DNS + Chromium History (domena + last title/URL) + **per-URL** `activity_website_pages` + atrybucja **per konto** z profilu `Users\{name}` (≥ 0.10.10); bez DPI / pełnej osi sekundowej |
| Blokada WWW + strona lokalna | Partial | hosts → LAN :80/:443 + lokalny CA (≥ 0.10.20); `*.domena` via DNS/NRPT (≥ 0.10.21) |
| Naruszenia blokad (WWW/app) | Yes | Users → Naruszenia; agent ≥ 0.10.22 raportuje próby (strona blokady / kill app); alert `block_violation` |
| Listy WWW static / dynamic | OK | `activity_web_filter_lists` (00031): textarea multi-domena, URL `.txt` (max 10 MB), worker co 5 min, CERT.pl jako przykład; expand do `block_rules` agenta; opcjonalne okno czasowe |
| Blokowanie WWW | Partial | Hosts sinkhole + lokalna strona HTML (≥ 0.10.12/0.10.15); bez integracji ze stosem TCP/IP Axence (WFP/MITM) — `*.*` default-deny nie działa w hosts |
| Wydruki + koszty | OK | PrintService + `print_cost_per_page` w polityce, UI Wydruki/summary + CSV |
| Nagłówki e-mail | OK | Outlook COM / .eml |
| Użycie łącza LAN/Internet | Partial | NIC + share z `GetExtendedTcpTable` (≥ 0.10.8); bez pełnego ConnTrack/DPI |
| Screenshoty aktywności | OK | JPEG periodyczne (policy) |
| Kategorie produktywności | OK | CRUD + score 7 dni **per użytkownik Windows** (usage × reguły) w UI/API/CSV |
| Digest dzienny produktywności | OK | `productivity_digest` (≥07:00 PL) |
| Dane w WWW | OK | Zakładki Users Activity |
| Dostęp przełożonych / własne dane | Partial | `client` + tenant/branch; opcjonalnie `windows_accounts` → filtr Activity (self); bez AD tree |

## 4. DataGuard

| Funkcja Axence | Status | Implementacja Ar-Net |
|---|---|---|
| Lista urządzeń / USB connect | OK | `usb_events` |
| Audyt operacji na nośnikach | OK | `usb_file_events` (USB + network shares) |
| Polityki audit/block zapisu | OK | Deny_Write (block bez listy) lub DeviceInstall AllowDeviceIDs (block + allow_list, ≥ 0.10.4) |
| ACL read/write/execute per user/AD | Out | — |
| Polityki per mapa / grupa AD | Partial | USB + Activity per tenant/branch (UI oddział = mapa `network_sites.branch_id`); bez grup AD |
| Alerty podłączenia / pliki | OK | Alert engine + notify |
| BitLocker / Firewall widok | OK | Inventory security |

## 5. HelpDesk — **Out (cały moduł)**

Tickety, SLA, KB, chat, komunikaty z potwierdzeniem, przetwarzanie mail→ticket — **nie wdrażamy**.
**Kiosk + dystrybucja plików** budujemy jako produkt **Inventory** (katalog MSI/EXE, upload, bulk `deploy_msi`), nie jako HelpDesk.
Remote access jest w Inventory/Computers (operacyjny), nie jako HelpDesk.

## 6. Inne

| Funkcja Axence | Status | Implementacja Ar-Net |
|---|---|---|
| Agent Windows | OK | .NET 8, mTLS, OTA podpisane |
| Ochrona agenta przed usunięciem | OK | Auto-start + `sc failure` / failureflag + service SDDL (IU bez stop/delete) + `icacls` RX Users na katalogu instalacji (≥ 0.10.5); admin/SYSTEM nadal może odinstalować |
| Axence netTools / app Android | Out | — |
| Backup panelu | OK | `arnetctl backup` |
| Nakivo | Extra | JSON-RPC `/c/router`; auto-sync 10 min; RPO edycja; restore result/task w UI; `JobManagement.run` przy `recovery_job_id` |

---

## Wersje kluczowe

| Wersja | Zakres |
|---|---|
| 0.8.x | DataGuard USB light, BitLocker/Firewall |
| 0.9.0 | Users Activity MVP (czas, app, WWW DNS, druk, łącze) |
| 0.10.0 | Blokady, produktywność, screenshoty, e-mail, file-audit, SNMP OID, branch policy |
| 0.10.1 | Digest produktywności, koszt wydruku, file-audit shares, AgentProtect |
| 0.10.2 | DNS WWW PL (`Nazwa rekordu`) + displaydns fallback; UI filtr WWW / Zbierz teraz |
| 0.10.3 | LAN/Internet NIC heuristic; Windows Product ID/key; DataGuard Deny_Write WPD/CD; AgentProtect auto+failureflag; UI system-errors |
| 0.10.4 | DataGuard allow_list (DeviceInstall); Win32_Share inventory; print cost w UI |
| 0.10.5 | AgentProtect service+install ACL; Office/M365 partial keys; SMART FailurePredictStatus |
| 0.10.6 | WWW Chromium History (last_title/last_url); migracja 00023 |
| 0.10.7 | Live CPU/RAM/disk w heartbeat; DataGuard UI branch/mapa; migracja 00024 |
| 0.10.8 | TCP table bandwidth share; client windows_accounts; live metrics 24h (00025) |
| 0.10.9 | WWW per-URL pages; inventory SW version + SMART history; live_* threshold alerts (00026); Activity `agent_id`; WU schedule edit |
| 0.10.10 | WWW Chromium → Windows account; summary `by_user` + host/`agent_id`; WU compliance KPIs (per klient) |
| 0.10.12 | Blokada WWW: lokalna strona HTML (`block_page_html`) na 127.0.0.1:80 + UI w Users → Blokady |
| 0.10.14 | Blokada WWW: sinkhole na adres LAN hosta (substytucja strony jak Axence), nie localhost |
| 0.10.15 | Listy WWW static/dynamic (CERT.pl), expand do hosts (do 20k), migracja 00031 |
| 0.10.13 | Ustawienia = Axence Główne→Opcje (`panel_options`: ogólne, monitoring, konserwacja, komunikaty, aktywność, zasoby) |

## Świadomie poza zakresem (nie-HelpDesk)

Pełny AD/GPO, Cloud Relay, NetFlow/DPI, MIB compiler UI, SNMP traps, syslog collector, assets/barcode/Android, baza wzorców SW, SNMP v3, pełne ACL DataGuard per AD user, ciągłe wykresy WMI live.

---

Dokumentacja produktu: [PRODUKT.md](PRODUKT.md) · audyt funkcjonalny: [AUDYT-FUNKCJONALNY.md](AUDYT-FUNKCJONALNY.md) · skrót RTF: [PRODUKT.rtf](PRODUKT.rtf).
