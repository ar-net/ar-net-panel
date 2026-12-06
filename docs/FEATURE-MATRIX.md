# Ar-Net Control Panel — macierz funkcji

**Zakres produktu:** Network · Inventory · Users · DataGuard · SmartTime · Alarmowanie · OTA. **Poza zakresem:** cały moduł HelpDesk.
**Agent docelowy:** ≥ **0.10.29** · Panel ≥ **0.10.20** · Migracje goose: **00016–00037**.  
**Ostatnia fala:** WWW `visit_duration` + Arc/Yandex; WFP static suffix; Thunderbird headers; Partial→OK (DPI/MITM/`*.*` = Out).

Statusy: **OK** = wdrożone · **Partial** = uproszczone / light · **Out** = poza zakresem (świadomie) · **HD** = HelpDesk (nie wdrażamy)

---

## 1. Network

| Funkcja | Status | Implementacja |
|---|---|---|
| Skanowanie / discovery urządzeń i TCP/IP | OK | Discovery CIDR + probe agent / panel |
| Mapy sieci (interaktywne) | OK | Mapa lokalizacji, drag-drop, status |
| Oddziały / lokalizacje | OK | `network_sites` + CIDR + MSP branches |
| Wielu administratorów, RBAC, audyt | OK | Role admin/operator/client + audit chain |
| PING / TCP / HTTP | OK | Checki + scheduler |
| SNMP v1/2c counters | OK | SNMP GET sysDescr/uptime/ifNumber + **snmp_oid**; trendy ifIn/ifOut (`snmp_poll_interfaces`, agent ≥ 0.10.16, UI Sieć) |
| SNMP v3 | Out | — |
| WMI counters (CPU/RAM/disk live) | OK | Heartbeat `live_*_pct` + historia 24h / sparkline (≥ 0.10.7/00025) + alerty progów `live_*_high` (00026, domyślnie 90%) |
| Event Log / usługi Windows | OK | Security + System/Application Error/Critical (`/system-errors`, zakładka Logi) + inventory usług (snapshot) |
| Syslog / SNMP traps | Out | — |
| Port mapping switchy / NetFlow | Out | — |
| MIB compiler | Out | — |
| Alerty event→akcja, e-mail | OK | `alert_rules` + kanały SMTP/webhook (test-send, auth) |
| Raporty sieci | OK | `network_uptime` = % uptime 7 dni z `network_device_status_history` |

## 2. Inventory

| Funkcja | Status | Implementacja |
|---|---|---|
| Lista aplikacji + Windows Update | OK | Inventory SW + WUA |
| Numery seryjne / klucze | OK | HW S/N + Windows Product ID/OEM + Office/M365 partial + Uninstall DigitalProductID (Adobe/Autodesk ≥ 0.10.27); bez pełnych retail |
| Szczegóły HW (CPU, RAM, dyski…) | OK | Inventory collectors |
| SMART | OK | Status + FailurePredictStatus + FailurePredictData (temp / reallocated / POH ≥ 0.10.27); bez vendor IOCTL |
| Udziały SMB | OK | `Win32_Share` w inventory (`shares`, agent ≥ 0.10.4) + UI Sprzęt |
| Konta lokalne | OK | Users / admins |
| Historia zmian HW/SW | OK | SW add/remove/**zmiana wersji** + MB/CPU/RAM/dyski + SMART status/predict_failure |
| Licencje / seats | OK | Seats vs substring; edycja seats/wzorca; opcjonalny `license_key` |
| Dystrybucja MSI/EXE | OK | `deploy_msi` + upload/bulk katalogu operatorskiego; kiosk self-service (`msi_catalog` + `catalog-deploy` dla roli `client`) |
| Baza wzorców oprogramowania | Out | — |
| Assets (ewidencja majątku, CSV, załączniki) | Out | — |
| Offline scanner / kody kreskowe / Android | Out | — |
| Skan plików użytkownika (multimedia/zip) | Out | — |
| Remote desktop | OK | HTML5 soft-KVM (nie HelpDesk ticket) |

## 3. Users + SmartTime

| Funkcja | Status | Implementacja |
|---|---|---|
| Czas pracy / przerwy | OK | `activity_sessions` |
| Aplikacje (active/running, elevated) | OK | `activity_app_usage` |
| Blokowanie aplikacji | OK | `BlockEnforcer` (kill) + reguły |
| WWW (wizyty, czas) | OK | DNS + Chromium `visits.visit_duration` (Chrome/Edge/Brave/Vivaldi/Opera/Arc/Yandex ≥ 0.10.29) + Firefox places + per-URL pages + per konto; **Out:** DPI / active-tab UIA |
| Blokada WWW + strona lokalna | OK | hosts → LAN :80/:443 + lokalny CA; HTTP+HTTPS komunikat (Schannel MachineKeySet, Firefox enterprise roots ≥ 0.10.25); `*.domena` NRPT+hosts; static w HB + dynamic CERT sync (≥ 0.10.24) |
| Naruszenia blokad (WWW/app) | OK | Users → Naruszenia; agent ≥ 0.10.22 raportuje próby (strona blokady / kill app); alert `block_violation` |
| Listy WWW static / dynamic | OK | `activity_web_filter_lists` (00031): textarea multi-domena, URL `.txt` (max 10 MB), worker co 5 min, CERT.pl jako przykład; expand do `block_rules` agenta; opcjonalne okno czasowe |
| Blokowanie WWW | OK | Hosts/NRPT + HTML HTTP/HTTPS; WFP ALE na dynamic + static exact/suffix apex+www (≥ 0.10.29) przy `tcpip_filter_enabled`; DoH off (≥ 0.10.26); **Out:** kernel MITM / `*.*` / PAC |
| Wydruki + koszty | OK | PrintService + `print_cost_per_page` w polityce, UI Wydruki/summary + CSV |
| Nagłówki e-mail | OK | Outlook COM / .eml / Thunderbird profile+Sent mbox (≥ 0.10.29) |
| Użycie łącza LAN/Internet | OK | NIC + TcpTable share + top procesy per-PID (≥ 0.10.27); bez ConnTrack/DPI |
| Screenshoty aktywności | OK | JPEG periodyczne (policy) |
| Kategorie produktywności | OK | CRUD + score 7 dni **per użytkownik Windows** (usage × reguły) w UI/API/CSV |
| Digest dzienny produktywności | OK | `productivity_digest` (≥07:00 PL); top apps + top konta Windows |
| Dane w WWW | OK | Zakładki Users Activity |
| Dostęp przełożonych / własne dane | OK | `client` + tenant/branch; `windows_accounts` filtruje Activity + CSV/raporty; Users wymusza wybór klienta (MSP); bez AD tree |

## 4. DataGuard

| Funkcja | Status | Implementacja |
|---|---|---|
| Lista urządzeń / USB connect | OK | `usb_events` |
| Audyt operacji na nośnikach | OK | `usb_file_events` (USB + network shares) |
| Polityki audit/block zapisu | OK | Deny_Write (block bez listy) lub DeviceInstall AllowDeviceIDs (block + allow_list, ≥ 0.10.4) |
| ACL read/write/execute per user/AD | Out | — |
| Polityki per mapa / grupa AD | OK | USB allow_list + Activity branch policy z walidacją branch∈tenant (mapa = oddział); bez grup AD |
| Alerty podłączenia / pliki | OK | Alert engine + notify |
| BitLocker / Firewall widok | OK | Inventory security |

## 5. HelpDesk — **Out (cały moduł)**

Tickety, SLA, KB, chat, komunikaty z potwierdzeniem, przetwarzanie mail→ticket — **nie wdrażamy**.
**Kiosk + dystrybucja plików** budujemy jako produkt **Inventory** (katalog MSI/EXE, upload, bulk `deploy_msi`), nie jako HelpDesk.
Remote access jest w Inventory/Computers (operacyjny), nie jako HelpDesk.

## 6. Inne

| Funkcja | Status | Implementacja |
|---|---|---|
| Agent Windows | OK | .NET 8, mTLS, OTA podpisane |
| Ochrona agenta przed usunięciem | OK | Auto-start + `sc failure` / failureflag + service SDDL (IU bez stop/delete) + `icacls` RX Users na katalogu instalacji (≥ 0.10.5); admin/SYSTEM nadal może odinstalować |
| Narzędzia mobilne / app Android | Out | — |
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
| 0.10.14 | Blokada WWW: sinkhole na adres LAN hosta (substytucja strony na LAN), nie localhost |
| 0.10.15 | Listy WWW static/dynamic (CERT.pl), expand do hosts (do 20k), migracja 00031 |
| 0.10.13 | Ustawienia = Główne→Opcje (`panel_options`: ogólne, monitoring, konserwacja, komunikaty, aktywność, zasoby) |
| 0.10.27 | Firefox WWW, SMART attrs, vendor keys, bandwidth per-PID, WFP static exact |
| 0.10.28 | Opera/Vivaldi/Chrome Beta WWW; schedule w revision dynamic; digest top konta; CSV kont hosta |
| 0.10.29 | Chromium visit_duration; Arc/Yandex; WFP static suffix; Thunderbird headers; Partial WWW/block → OK |

## Świadomie poza zakresem (nie-HelpDesk)

Pełny AD/GPO, Cloud Relay, NetFlow/DPI, active-tab UIA, kernel MITM WWW / `*.*` / PAC, MIB compiler UI, SNMP traps, syslog collector, assets/barcode/Android, baza wzorców SW, SNMP v3, pełne ACL DataGuard per AD user, ciągłe wykresy WMI live, HelpDesk.

---

Dokumentacja produktu: [PRODUKT.md](PRODUKT.md) · audyt funkcjonalny: [AUDYT-FUNKCJONALNY.md](AUDYT-FUNKCJONALNY.md) · skrót RTF: [PRODUKT.rtf](PRODUKT.rtf).
