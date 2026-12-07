# Audyt parity: Axence nVision ↔ Ar-Net Control Panel

**Data:** 2026-12-07 · **Źródło Axence:** [Functionality of modules](https://manual.axence.net/nvision_modules.html) (6 modułów) + akcje Alarmowanie.  
**Źródło Ar-Net:** kod (`handlers_*.go`, `app.js`, agent `0.11.2`, migracje ≤00040), nie marketing.  
**Skala:** **81** funkcji z listy Axence + **4** Extra Ar-Net.

| Status | Znaczenie |
|---|---|
| **OK** | Działa end-to-end (API + egzekucja + sensowny UI) |
| **Partial** | Uproszczone / API bez UI / brak części Axence |
| **Missing** | Brak w produkcie (świadomie lub jeszcze nie) |
| **Extra** | Tylko Ar-Net (poza Axence) |

---

## Podsumowanie liczbowe

| Moduł Axence | OK | Partial | Missing | Pokrycie OK+Partial |
|---|---:|---:|---:|---:|
| 1. Network | 5 | 10 | 2 | 15/17 (88%) |
| 2. Inventory | 8 | 6 | 5 | 14/19 (74%) |
| 3. Users | 10 | 1 | 0 | 11/11 (100%) |
| 4. HelpDesk | 7 | 3 | 0 | 10/10 (100%*) |
| 5. DataGuard | 5 | 2 | 1 | 7/8 (88%) |
| 6. SmartTime | 4 | 1 | 0 | 5/5 (100%) |
| Alarmowanie / skrypty | 7 | 1 | 3 | 8/11 (73%) |
| **Σ 81** | **46** | **24** | **11** | **70/81 (86%)** |
| Extra Ar-Net | — | — | — | Nakivo, SaaS Atlas, OTA, Tray |

\* HelpDesk: pokrycie pozycji listy; głębokość (załączniki ticketów, kategorie HD, AD staff, auto-IMAP) nadal Partial.

**Werdykt:** pełna funkcjonalność „jak Axence” = **~57% OK czysto**; z Partial ≈ **86%** powierzchni funkcji. Największe dziury: **Network deep** (syslog, SNMP v3, port-map UI), **Inventory mobile/offline/barcode/file-scan**, **DataGuard ACL+porty nie-USB**, **Alarmowanie** (SMS, sound, write-to-file, SNMP trap out).

---

## 1. Network

| # | Funkcja Axence | Status | Ar-Net |
|---|---|---|---|
| 1 | Discovery urządzeń + TCP/IP | OK | Probe CIDR / agent `network_probe` |
| 2 | Mapy interaktywne, smart maps, custom tools | Partial | Mapa lokalizacji + oddziały; brak smart maps / custom tools menu |
| 3 | Multi-admin, uprawnienia, log dostępu | OK | RBAC + audyt hash-chain |
| 4 | Dostęp WWW do konsoli | OK | Panel SPA HTTPS |
| 5 | Automatyczny backup serwera | OK | `arnetctl backup` + timer |
| 6 | PING/SMB/HTTP/POP3/SNMP/IMAP/SQL | Partial | icmp, tcp_port, http, snmp, snmp_oid — **bez** SMB/POP3/IMAP/SQL checks |
| 7 | WMI CPU/RAM/disk/network live | Partial | live CPU/RAM/disk; brak live network WMI |
| 8 | Zmiany usług Windows + Event Log | Partial | Event Log + system-errors OK; usługi = snapshot, nie alerty change |
| 9 | SNMP v1/2/3 | Partial | v1/2c + OID; **brak v3** |
| 10 | Syslog | Missing | — |
| 11 | SNMP traps | Partial | Tabela + ingest API; brak UDP listener / UI |
| 12 | Port mapping switchy / ruch | Partial | Tabele/API NetFlow/port_maps; brak UI |
| 13 | Dystrybucja plików WMI | Missing | Tylko `deploy_msi` (nie WMI copy) |
| 14 | MIB compiler | Partial | Store OID JSON; nie kompilator |
| 15 | Alerty event→akcja | OK | `alert_rules` |
| 16 | Desktop / e-mail / SMS + corrective | Partial | e-mail/webhook/Teams + corrective; SMS brak; desktop=tray |
| 17 | Raporty sieć (user/grupa/mapa/atlas) | Partial | `network_uptime` 7d — węższy zakres |

## 2. Inventory

| # | Funkcja Axence | Status | Ar-Net |
|---|---|---|---|
| 18 | Lista aplikacji + Windows Update | Partial | Uninstall + WUA; brak skanu dysku EXE |
| 19 | Numery seryjne / klucze SW | OK | Windows/Office/vendor keys |
| 20 | Pliki EXE + wpisy rejestru (pełny) | Missing | Poza Uninstall |
| 21 | Multimedia / zip + metadane | Missing | Tabela `file_scan_results` bez agenta/UI |
| 22 | Sprzęt szczegółowy | OK | HardwareCollector + UI |
| 23 | Startup, konta, shares, SMART, Task Scheduler | Partial | konta/shares/SMART OK; **startup + Task Scheduler brak** |
| 24 | Audyt inwentaryzacji | OK | `inventory_changes` |
| 25 | Dystrybucja + **deinstalacja** MSI | Partial | deploy OK; uninstall MSI brak |
| 26 | Menedżer pakietów MSI | OK | katalog / kiosk |
| 27 | Baza wzorców SW | OK | `software_patterns` + seed 00040 |
| 28 | Licencje / seats | OK | `/licenses` |
| 29 | Historia zmian HW/SW | OK | inventory-changes |
| 30 | Assets (typy, atrybuty, załączniki, CSV) | Partial | CRUD+CSV+category; załączniki = tabela bez UI |
| 31 | Alerty instalacji SW / zmiany HW | Partial | historia/raport; brak dedykowanego event type w rules |
| 32 | Offline inventory scanner | Missing | — |
| 33 | Kody kreskowe / QR assets | Missing | — |
| 34 | Android Inventory Assistant | Partial | API mobile stub |
| 35 | Skan plików użytkownika + podgląd | Missing | — |
| 36 | Remote desktop | OK | soft-KVM HTML5 |

## 3. Users

| # | Funkcja Axence | Status | Ar-Net |
|---|---|---|---|
| 37 | Przegląd aktywności | OK | `#/users` |
| 38 | Czas pracy + przerwy | OK | sessions + idle |
| 39 | Aplikacje active/inactive + elevated | OK | app_usage |
| 40 | Blokada aplikacji | OK | BlockEnforcer |
| 41 | WWW + tytuły + czas | OK | Chromium/Firefox + duration |
| 42 | Blokada WWW | OK | hosts/NRPT/WFP (**Out:** pełne DPI/MITM/`*.*`) |
| 43 | Wydruki + koszty | OK | + print_cost |
| 44 | Nagłówki e-mail | OK | Outlook/Thunderbird |
| 45 | Użycie łącza | OK | NIC + TcpTable + per-PID |
| 46 | Screenshoty | OK | policy JPEG |
| 47 | Dostęp przełożonych / własne dane | Partial | rola client + windows_accounts; **bez drzewa AD** |

## 4. HelpDesk

| # | Funkcja Axence | Status | Ar-Net |
|---|---|---|---|
| 48 | Tickety WWW | OK | `#/helpdesk` |
| 49 | SLA | OK | polityki + UI |
| 50 | Knowledge base | OK | KB |
| 51 | Chat | OK | wątki |
| 52 | Komunikaty + ACK | OK | broadcasts + tray |
| 53 | Remote (consent / block input) | OK | soft-KVM (consent light) |
| 54 | Remote cmd / PowerShell | OK | Skrypty / `run_script` |
| 55 | Dystrybucja plików / zadania offline | Partial | MSI catalog; nie pełny kiosk plików |
| 56 | Mail→ticket | Partial | skrzynki + ingest; **brak auto-poller IMAP** |
| 57 | KPI / widgety HD | Partial | raporty licznikowe |
| — | Załączniki w ticketach | Partial | brak upload UI (events = komentarze) |
| — | Kategorie HD + przypisanie staff | Missing | — |
| — | Integracja AD użytkowników HD | Partial | konektory AD API (fala 5) bez pełnego UI Users |

## 5. DataGuard

| # | Funkcja Axence | Status | Ar-Net |
|---|---|---|---|
| 58 | Lista / zdarzenia podłączeń | OK | usb_events |
| 59 | Audyt plików USB + shares | OK | usb_file_events |
| 60 | Polityki block zapisu | OK | Deny_Write / allow_list |
| 61 | ACL R/W/X per user/AD | Partial | tabela/API ACL; **brak egzekucji agenta** |
| 62 | Polityki per mapa / grupa AD | Partial | oddział=mapa; AD groups brak |
| 63 | Alerty connect / pliki | OK | alert engine |
| 64 | BitLocker / Firewall widok | OK | inventory security |
| 65 | Blokada portów poza USB (BT, COM…) | Missing | tylko Removable/WPD/CD |

## 6. SmartTime

| # | Funkcja Axence | Status | Ar-Net |
|---|---|---|---|
| 66 | Wizualizacja aktywności (web) | Partial | tabele/KPI Users — nie pełny dashboard Axence |
| 67 | Kategorie produktywności | OK | CRUD |
| 68 | Dzienny digest | OK | productivity_digest |
| 69 | Raporty dla przełożonych | OK | summary + CSV |
| 70 | UI WWW SmartTime | OK | `#/users/produktywnosc` |

## Alarmowanie / skrypty (cross)

| # | Funkcja Axence | Status | Ar-Net |
|---|---|---|---|
| 71 | Powiadomienie desktop | Partial | tray; nie jako akcja reguły |
| 72 | Dźwięk / speech | Missing | — |
| 73 | E-mail / webhook / Teams | OK | kanały |
| 74 | Uruchom program zdalnie | OK | run_command / run_script |
| 75 | Zapisz alert do pliku | Missing | — |
| 76 | Wyślij SNMP Trap (akcja) | Missing | — |
| 77 | Wake on LAN | OK | `/agents/{id}/wake` |
| 78 | Start/stop usługi | OK | service_control |
| 79 | Shutdown / restart | OK | reboot/shutdown |
| 80 | Wpis Event Log | OK | write_event_log |
| 81 | Biblioteka skryptów / konsola | OK | docs/SCRIPTS.md |

## Inne (Axence „Other”)

| Funkcja | Status | Ar-Net |
|---|---|---|
| Ochrona agenta przed usunięciem | OK | AgentProtect |
| Agent Windows | OK | .NET 8 + tray ≥0.11 |
| Axence netTools | Missing | (osobny produkt Axence) |
| Aplikacja mobilna Android | Missing / Partial | tylko stub API |

## Extra Ar-Net (poza Axence)

| Extra | Status |
|---|---|
| Nakivo backup / RPO / restore 2×admin | Extra |
| SaaS multi-tenant (Atlas + izolacja) | Extra |
| OTA podpisane agentów | Extra |
| Agent tray + monitoring notice | Extra |

---

## Priorytet luk (żeby dojść do „pełnej funkcjonalności”)

### P0 — duże luki Axence, nadal Missing/słabe Partial
1. Syslog collector + UI  
2. SNMP v3 + traps UDP receiver + UI  
3. DataGuard ACL egzekucja + porty BT/COM  
4. Inventory: offline scanner / barcode / file-scan agent  
5. Auto IMAP poller mail→ticket  
6. Załączniki ticketów + kategorie HD  

### P1 — domknięcie Partial
7. Checki SMB/POP3/IMAP/SQL  
8. MSI uninstall + alerty inventory→rules  
9. Startup programs + Task Scheduler w inventory  
10. Assets attachments UI  
11. AD tree w Users / DataGuard groups  
12. Desktop notification jako akcja alert_rules  

### P2 — nice-to-have / Out świadome
13. Sound/speech, write-to-file, SNMP trap out  
14. Android Inventory Assistant pełny  
15. Smart maps / custom tools  
16. DPI / MITM / `*.*` lockdown  

---

## Mapowanie nawigacji Ar-Net → 6 modułów

| Axence | Menu Ar-Net (MSP / admin klienta) |
|---|---|
| Network | Sieć · Alarmowanie |
| Inventory | Computers · Agenci · Licencje · Zasoby · Aktualizacje |
| Users + SmartTime | Users (czas, app, WWW, …, produktywność) |
| HelpDesk | HelpDesk (tickety, SLA, KB, chat, poczta, …) |
| DataGuard | DataGuard |
| — | Platforma SaaS · Nakivo · Audyt |
