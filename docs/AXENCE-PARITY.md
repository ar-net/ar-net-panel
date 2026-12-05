# Ar-Net Control Panel ↔ Axence nVision — macierz zgodności

Źródła analizy (oficjalna dokumentacja Axence):

- [Functionality of modules](https://manual.axence.net/nvision_modules.html)
- [Program overview](https://manual.axence.net/program_overview.html)
- [Funkcjonalność modułów (PL)](https://instrukcja.axence.net/nvision_modules.html)
- [Przegląd PL](https://axence.net/help/nVision17/pl/program_overview.html)

**Zakres produktu Ar-Net:** pełna kompatybilność operacyjna z modułami Network, Inventory, Users, DataGuard i SmartTime **bez** modułu HelpDesk.
**Agent docelowy:** ≥ **0.10.1** · Migracje goose: **00016–00019**.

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
| SNMP v1/2c counters | Partial | SNMP GET sysDescr/uptime/ifNumber + **snmp_oid** |
| SNMP v3 | Out | — |
| WMI counters (CPU/RAM/disk live) | Partial | Inventory / metryki hosta (nie ciągłe wykresy WMI) |
| Event Log / usługi Windows | Partial | Telemetria Security + inventory usług |
| Syslog / SNMP traps | Out | — |
| Port mapping switchy / NetFlow | Out | — |
| MIB compiler | Out | — |
| Alerty event→akcja, e-mail | OK | `alert_rules` + kanały notify |
| Raporty sieci | OK | `network_uptime` CSV/PDF |

## 2. Inventory

| Funkcja Axence | Status | Implementacja Ar-Net |
|---|---|---|
| Lista aplikacji + Windows Update | OK | Inventory SW + WUA |
| Numery seryjne / klucze | Partial | Gdzie dostępne z rejestru |
| Szczegóły HW (CPU, RAM, dyski…) | OK | Inventory collectors |
| SMART, udziały, konta lokalne | OK | Inventory + Users konta |
| Historia zmian HW/SW | OK | `inventory_changes` |
| Licencje / seats | OK | Moduł licenses |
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
| WWW (wizyty, czas) | Partial | DNS Client / displaydns (bez pełnych URL/title) |
| Blokowanie WWW | OK | Hosts file sinkhole |
| Wydruki + koszty | OK | PrintService + `print_cost_per_page` |
| Nagłówki e-mail | OK | Outlook COM / .eml |
| Użycie łącza LAN/Internet | Partial | NIC counters (MVP: głównie internet) |
| Screenshoty aktywności | OK | JPEG periodyczne (policy) |
| Kategorie produktywności | OK | `productivity_categories` / rules |
| Digest dzienny produktywności | OK | `productivity_digest` (≥07:00 PL) |
| Dane w WWW | OK | Zakładki Users Activity |
| Dostęp przełożonych / własne dane | Partial | Rola `client` + scope tenanta (nie pełny tree AD) |

## 4. DataGuard

| Funkcja Axence | Status | Implementacja Ar-Net |
|---|---|---|
| Lista urządzeń / USB connect | OK | `usb_events` |
| Audyt operacji na nośnikach | OK | `usb_file_events` (USB + network shares) |
| Polityki audit/block zapisu | Partial | Deny_Write removable (MVP) |
| ACL read/write/execute per user/AD | Out | — |
| Polityki per mapa / grupa AD | Partial | Tenant + branch USB / Activity policies |
| Alerty podłączenia / pliki | OK | Alert engine + notify |
| BitLocker / Firewall widok | OK | Inventory security |

## 5. HelpDesk — **Out (cały moduł)**

Tickety, SLA, KB, chat, komunikaty z potwierdzeniem, kiosk, dystrybucja plików jako produkt HelpDesk, przetwarzanie mail→ticket — **nie wdrażamy**.
Remote access jest w Inventory/Computers (operacyjny), nie jako HelpDesk.

## 6. Inne

| Funkcja Axence | Status | Implementacja Ar-Net |
|---|---|---|
| Agent Windows | OK | .NET 8, mTLS, OTA podpisane |
| Ochrona agenta przed usunięciem | Partial | Service recovery (`AgentProtect`) |
| Axence netTools / app Android | Out | — |
| Backup panelu | OK | `arnetctl backup` |
| Nakivo | Extra | Własny dodatek Ar-Net (nie Axence) |

---

## Wersje kluczowe

| Wersja | Zakres |
|---|---|
| 0.8.x | DataGuard USB light, BitLocker/Firewall |
| 0.9.0 | Users Activity MVP (czas, app, WWW DNS, druk, łącze) |
| 0.10.0 | Blokady, produktywność, screenshoty, e-mail, file-audit, SNMP OID, branch policy |
| 0.10.1 | Digest produktywności, koszt wydruku, file-audit shares, AgentProtect |

## Świadomie poza zakresem (nie-HelpDesk)

Pełny AD/GPO, Cloud Relay, NetFlow/DPI, MIB compiler UI, SNMP traps, syslog collector, assets/barcode/Android, baza wzorców SW, SNMP v3, pełne ACL DataGuard per AD user.
