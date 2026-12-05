# Ar-Net Control Panel ↔ Axence nVision — macierz zgodności

Źródła analizy (oficjalna dokumentacja Axence):

- [Functionality of modules](https://manual.axence.net/nvision_modules.html)
- [Program overview](https://manual.axence.net/program_overview.html)
- [Funkcjonalność modułów (PL)](https://instrukcja.axence.net/nvision_modules.html)
- [Przegląd PL](https://axence.net/help/nVision17/pl/program_overview.html)

**Zakres produktu Ar-Net:** pełna kompatybilność operacyjna z modułami Network, Inventory, Users, DataGuard i SmartTime **bez** modułu HelpDesk.
**Agent docelowy:** ≥ **0.10.8** · Migracje goose: **00016–00025**.  
**Ostatnia fala:** TCP LAN/Internet share, client Windows self-scope, live metrics 24h sparkline.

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
| WMI counters (CPU/RAM/disk live) | Partial | Heartbeat `live_*_pct` + historia 24h / sparkline (≥ 0.10.7/00025); bez alertów progów |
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
| Historia zmian HW/SW | Partial | SW + MB/CPU/RAM + dyski (add/remove); bez pełnej historii per atrybut SMART |
| Licencje / seats | OK | Seats vs substring; edycja seats/wzorca; opcjonalny `license_key` |
| Dystrybucja MSI | OK | `deploy_msi` |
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
| WWW (wizyty, czas) | Partial | DNS + Chrome/Edge/Brave History (host + last title/URL, ≥ 0.10.6); bez pełnej osi czasu per-URL / DPI |
| Blokowanie WWW | OK | Hosts file sinkhole |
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

Tickety, SLA, KB, chat, komunikaty z potwierdzeniem, kiosk, dystrybucja plików jako produkt HelpDesk, przetwarzanie mail→ticket — **nie wdrażamy**.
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

## Świadomie poza zakresem (nie-HelpDesk)

Pełny AD/GPO, Cloud Relay, NetFlow/DPI, MIB compiler UI, SNMP traps, syslog collector, assets/barcode/Android, baza wzorców SW, SNMP v3, pełne ACL DataGuard per AD user, ciągłe wykresy WMI live.

---

Dokumentacja produktu: [PRODUKT.md](PRODUKT.md) · audyt funkcjonalny: [AUDYT-FUNKCJONALNY.md](AUDYT-FUNKCJONALNY.md) · skrót RTF: [PRODUKT.rtf](PRODUKT.rtf).
