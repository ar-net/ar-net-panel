# Ar-Net Control Panel — macierz funkcji

**Zakres:** 6 modułów jak Axence nVision + Alarmowanie/skrypty + Extra (Nakivo/SaaS/OTA).  
**Agent:** ≥ **0.11.2** · Panel ≥ **0.10.20** · Migracje: **00016–00040**.  
**Pełny audyt punkt‑po‑punkcie (81 funkcji):** [AXENCE-AUDIT.md](AXENCE-AUDIT.md) · skrypty: [SCRIPTS.md](SCRIPTS.md).

| Status | Znaczenie |
|---|---|
| **OK** | End-to-end |
| **Partial** | Uproszczone / API bez pełnego UI lub bez pełnej egzekucji |
| **Missing / Out** | Brak (Out = świadomie poza MVP, jeśli zaznaczono) |

**Skrót audytu 2026-12-07:** OK **46** · Partial **24** · Missing **11** → powierzchnia **70/81 (86%)**; czyste OK **~57%**.

---

## 1. Network

| Funkcja | Status | Implementacja |
|---|---|---|
| Discovery / skan TCP/IP | OK | Probe + agent `network_probe` |
| Mapy sieci (lokalizacje) | Partial | Drag-drop; brak smart maps / custom tools |
| RBAC + audyt adminów | OK | admin/operator/client + audit chain |
| Konsola WWW | OK | SPA |
| Backup serwera | OK | `arnetctl backup` + timer |
| Checki PING/TCP/HTTP/SNMP | Partial | brak SMB/POP3/IMAP/SQL jako kinds |
| WMI live CPU/RAM/disk | Partial | brak live network WMI |
| Event Log + usługi | Partial | Logi OK; usługi = snapshot |
| SNMP v1/2c | OK | + snmp_oid + ifIn/ifOut |
| SNMP v3 | Missing | — |
| Syslog | Missing | — |
| SNMP traps | Partial | ingest/API; brak UDP listener/UI |
| Port mapping / NetFlow | Partial | tabele/API; brak UI |
| Dystrybucja WMI | Missing | tylko deploy_msi |
| MIB compiler | Partial | store OID ≠ compiler |
| Alerty event→akcja | OK | alert_rules |
| Powiadomienia + corrective | Partial | e-mail/webhook/Teams; SMS brak |
| Raporty sieci | Partial | network_uptime 7d |

## 2. Inventory

| Funkcja | Status | Implementacja |
|---|---|---|
| Aplikacje + Windows Update | Partial | Uninstall + WUA; bez skanu EXE na dysku |
| Klucze / S/N SW | OK | Windows/Office/vendor |
| Pełny rejestr EXE | Missing | — |
| Multimedia / zip scan | Missing | tabela bez agenta |
| Sprzęt szczegółowy | OK | collectors + UI |
| Startup / Task Scheduler | Partial | shares/SMART/konta OK; startup/scheduler brak |
| Audyt / historia zmian | OK | inventory_changes |
| Deploy MSI | OK | catalog + bulk |
| Uninstall MSI | Missing | — |
| Wzorce SW | OK | software_patterns + seed 00040 |
| Licencje | OK | seats |
| Assets + CSV | Partial | CRUD+CSV; załączniki bez UI |
| Alerty SW/HW change | Partial | raport; brak event w rules |
| Offline scanner | Missing | — |
| Barcode / QR assets | Missing | — |
| Android inventory | Partial | API stub |
| Remote desktop | OK | soft-KVM |

## 3. Users + 6. SmartTime

| Funkcja | Status | Implementacja |
|---|---|---|
| Czas / przerwy / app / elevated | OK | Activity |
| Blokady app + WWW | OK | BlockEnforcer + hosts/NRPT/WFP (**Out:** DPI/MITM/`*.*`) |
| WWW wizyty + duration | OK | Chromium/Firefox ≥0.10.29 |
| Wydruki + koszt | OK | |
| E-mail headers | OK | Outlook/Thunderbird |
| Łącze / screenshoty | OK | |
| Produktywność + digest | OK | SmartTime w Users |
| Dostęp przełożonych / własne | Partial | client + windows_accounts; bez AD tree |
| Wizualizacja SmartTime (Axence-like) | Partial | KPI/tabele ≠ pełny dashboard Axence |

## 4. HelpDesk

| Funkcja | Status | Implementacja |
|---|---|---|
| Tickety / SLA / KB / chat / broadcast+ACK | OK | `#/helpdesk` · tenant SaaS |
| Remote + skrypty | OK | soft-KVM + run_script |
| Mail→ticket | Partial | IMAP config + ingest; brak auto-poller |
| Załączniki ticketów / kategorie staff | Partial / Missing | komentarze OK; brak upload/kategorii |
| KPI HD | Partial | raporty licznikowe |
| Dystrybucja plików (nie tylko MSI) | Partial | kiosk MSI |

## 5. DataGuard

| Funkcja | Status | Implementacja |
|---|---|---|
| USB connect + file audit (+shares) | OK | |
| Block zapisu / allow_list | OK | |
| Alerty | OK | |
| BitLocker / Firewall widok | OK | |
| ACL R/W/X per user/AD | Partial | API/tabela; brak egzekucji agenta |
| Polityki per AD group | Partial | oddział=mapa; AD groups brak |
| Porty BT/COM/… | Missing | tylko Removable/WPD/CD |

## Alarmowanie / skrypty

| Funkcja | Status | Implementacja |
|---|---|---|
| E-mail / webhook / Teams | OK | |
| Biblioteka skryptów / konsola | OK | SCRIPTS.md · agent ≥0.11 |
| service_control / Event Log / reboot / shutdown / WoL | OK | ≥0.11.2 |
| Desktop (tray) jako akcja reguły | Partial | tray istnieje |
| SMS / sound / write-to-file / SNMP trap out | Missing | — |

## Extra Ar-Net

| Funkcja | Status |
|---|---|
| Nakivo | Extra |
| SaaS multi-tenant Atlas | Extra |
| OTA agent | Extra |
| Agent tray + monitoring notice | Extra |
| Ochrona agenta | OK |

---

## Wersje kluczowe (skrót)

| Wersja | Zakres |
|---|---|
| ≤0.10.29 | Users/WWW/WFP/Thunderbird; Partial→OK WWW light |
| 0.11.0 | Tray + HelpDesk SaaS + run_script |
| 0.11.1 | reboot/shutdown/WoL |
| 0.11.2 | service_control, write_event_log, Assets CSV, HD mail ingest |

Szczegóły i priorytety P0–P2: **[AXENCE-AUDIT.md](AXENCE-AUDIT.md)**.
