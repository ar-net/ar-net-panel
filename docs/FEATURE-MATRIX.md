# Ar-Net Control Panel — macierz funkcji

**Zakres produktu:** Network · Inventory · Users · DataGuard · SmartTime · Alarmowanie · HelpDesk · OTA · Mobile.
**Agent docelowy:** ≥ **0.12.1** (tray **0.12.1**) · Panel ≥ **0.14.2** · Migracje goose: **00016–00067**.  
**Ostatnia fala:** full coverage 0.14.x — licencje per klient, ribbon, user/smart maps, check_summary chips, agent profiles, smart groups/merge, AD OU, QR/Code128/protokół, Regulacje.

Statusy: **OK** = wdrożone · **Partial** = uproszczone / light · **Out** = poza zakresem (świadomie; nie w monorepo)

---

## 1. Network

| Funkcja | Status | Implementacja |
|---|---|---|
| Skanowanie / discovery urządzeń i TCP/IP | OK | Discovery CIDR + probe agent / panel |
| Mapy sieci (interaktywne) | OK | Mapa lokalizacji + **user/smart maps** (`network_maps`, `#/siec/mapy`), drzewo private/public |
| Check summary / chipy usług | OK | `include=check_summary` → PING/DNS/HTTP/SNMP/RDP/SSH/SMB |
| Duplikaty urządzeń | OK | `GET /network/devices/duplicates` + `#/siec/duplikaty` |
| Oddziały / lokalizacje | OK | `network_sites` + CIDR + MSP branches |
| Wielu administratorów, RBAC, audyt | OK | Role admin/operator/client + audit chain |
| PING / TCP / HTTP | OK | Checki + scheduler |
| SNMP v1/2c counters | OK | SNMP GET sysDescr/uptime/ifNumber + **snmp_oid**; trendy ifIn/ifOut (`snmp_poll_interfaces`, agent ≥ 0.10.16, UI Sieć) |
| SNMP v3 | OK | `snmp_v3_credentials` (AES-256-GCM) + UI; agent ≥ 0.12.1 SharpSnmpLib GET (authNoPriv/authPriv); checki z `snmpv3_cred_id` dostają passphrase w payloadzie komendy |
| WMI counters (CPU/RAM/disk/net live) | OK | Heartbeat `live_*_pct` + `live_net_bps` (≥ 0.12.1 / 00045) + historia 24h / sparkline + alerty `live_*_high` |
| Event Log / usługi Windows | OK | Security + System/Application Error/Critical (`/system-errors`, zakładka Logi) + inventory usług (snapshot) + **detekcja zmian usług** (snapshot diff, alert `service_state_changed`) |
| Syslog / SNMP traps | OK | `syslog_events` tbl + UDP/TCP collector (RFC3164/5424, `ARNET_SYSLOG_LISTEN`) + UDP SNMP trap receiver (`ARNET_SNMP_TRAP_LISTEN`, BER decode) + UI Syslog |
| Port mapping switchy / NetFlow | OK | Port-maps CRUD UI; agregaty dzienne + POST ingest; kolektory UDP **NetFlow v5** (`ARNET_NETFLOW_LISTEN`), **IPFIX v10** (`ARNET_IPFIX_LISTEN`), **sFlow v5** (`ARNET_SFLOW_LISTEN`); status w UI `#/siec/netflow` |
| MIB compiler | OK / Partial | MIB Browser: JSON `oid_tree` + **importer SMIv2 subset** (`.mib`/`.txt` → `OBJECT-TYPE`/`MODULE-IDENTITY`); OID search + ifDescr; pełny RFC 2578 compiler = poza produktem (netTools) |
| Alerty event→akcja, e-mail | OK | `alert_rules` + kanały SMTP/webhook (test-send, auth) + nowe akcje: `write_to_file`, `send_snmp_trap`, `desktop_notify`, `sms` (gateway webhook) |
| Raporty sieci | OK | `network_uptime` + UI `#/siec/uptime-report` (`observed_at`); hub `#/raporty` / `#/network` landing |
| Raporty / podsumowania (CSV/PDF) | OK | 20 kinds w `reports` (m.in. alerts/HD SLA/inventory snapshot/block/bandwidth); params from/to/branch; schedules; SPA daty + HelpDesk SLA |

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
| Licencje / seats | OK | Seats vs substring **lub regex** z `software_patterns` (`pattern_id`, 00051); opcjonalny `license_key` |
| Licencja produktu per klient | OK | `tenant_licenses` AR-… · enroll `license_key` · `#/o-programie` · reveal |
| Paczki agenta per klient (MSI/ZIP) | OK | `GET /clients/{id}/agent-installer.(msi\|zip)` — osadzony `server_url` + `license_key` (revealable); ZIP: `install-config.json`; MSI: patch placeholderów WiX |
| Profile agentów | OK | `agent_profiles` + bindings · `#/platforma/profile-agentow` |
| Smart groups / merge Users | OK | `user_smart_groups` · `activity_user_identities` · `#/users/smart-groups` · `#/users/merge` |
| Etykiety QR / Code128 / protokół | OK | `/assets/{id}/qr` PNG · `/barcode` · `/protocol.pdf` · druk etykiet |
| Regulacje prawne | OK | `compliance_notices` + ACK + PDF · `#/regulacje` |
| Dystrybucja MSI/EXE | OK | `deploy_msi` + upload/bulk + kiosk; UI `#/inventory/dystrybucja`; deploy wymaga widoczności agenta (tenant); Atlas gate |
| Baza wzorców oprogramowania | OK | Seed globalny 00040/00046/00048 + **mega seed 00054** (setki wzorców Office/Adobe/CAD/ERP/PL-EU) + CRUD per tenant; katalog nadal rosnący |
| Assets (ewidencja majątku, CSV, załączniki) | OK | `assets` tbl + CRUD API + UI detail + załączniki upload/download/delete (`asset_attachments`) + kod QR SVG (`arnet://asset/{uuid}`) |
| Offline scanner / kody kreskowe / Android | OK | PowerShell offline scanner (generatePS1, `offline_scan_sessions`) + import JSON + UI; QR code per asset |
| Skan plików użytkownika (multimedia/zip) | OK | `file_scan_policies` + agent `file_scan` command (FileScan.cs; media/archive/exe) + API get/put policy |
| Remote desktop | OK | HTML5 soft-KVM + **Cloud Relay dial-out** (`ARNET_RELAY_ENABLED`, agent → panel WS; viewer przez panel; status „via relay”) |

## 3. Users + SmartTime

| Funkcja | Status | Implementacja |
|---|---|---|
| Czas pracy / przerwy | OK | `activity_sessions` |
| Aplikacje (active/running, elevated) | OK | `activity_app_usage` |
| Blokowanie aplikacji | OK | `BlockEnforcer` (kill) + reguły |
| WWW (wizyty, czas) | OK | DNS + Chromium `visit_duration` + Firefox + per-URL + per konto; **UIA active-tab** (tytuł/URL foreground, flaga `uia_active_tab_enabled`, migr. 00055) — bez sniffera DPI L7 |
| Blokada WWW + strona lokalna | OK | hosts → LAN :80/:443 + lokalny CA; HTTP+HTTPS komunikat (Schannel MachineKeySet, Firefox enterprise roots ≥ 0.10.25); `*.domena` NRPT+hosts; static w HB + dynamic CERT sync (≥ 0.10.24) |
| Naruszenia blokad (WWW/app) | OK | Users → Naruszenia; agent ≥ 0.10.22 raportuje próby (strona blokady / kill app); alert `block_violation` |
| Listy WWW static / dynamic | OK | `activity_web_filter_lists` (00031): textarea multi-domena, URL `.txt` (max 10 MB), worker co 5 min, CERT.pl jako przykład; expand do `block_rules` agenta; opcjonalne okno czasowe |
| Blokowanie WWW | OK | Hosts/NRPT + HTML HTTP/HTTPS; WFP ALE; **PAC + lokalny proxy HTTP** (`pac_enabled`/`mitm_enabled`); **deny-default** + allowlist (`web_deny_default`, migr. 00053); TLS intercept tylko hosty block + lokalny CA — bez kernel WFP callout |
| Wydruki + koszty | OK | PrintService + `print_cost_per_page` w polityce, UI Wydruki/summary + CSV |
| Nagłówki e-mail | OK | Outlook COM / .eml / Thunderbird profile+Sent mbox (≥ 0.10.29) |
| Użycie łącza LAN/Internet | OK | NIC + TcpTable share + top procesy per-PID (≥ 0.10.27); bez ConnTrack/DPI |
| Screenshoty aktywności | OK | JPEG periodyczne (policy) |
| Kategorie produktywności | OK | CRUD kategorii własnych (productive/neutral/unproductive) + reguły app/WWW; score **per użytkownik Windows** (`?account=`) w UI/API/CSV |
| Digest dzienny produktywności | OK | `productivity_digest` (≥07:00 PL); top apps + top konta Windows |
| Odwiedzone strony per user | OK | `/activity/websites` + pages z `account` + kolumny level/category; filtr UI + raport `visited_websites` |
| Dane w WWW | OK | Zakładki Users Activity + picker użytkownika Windows (`/activity/accounts`) |
| Dostęp przełożonych / własne dane | OK | `client` + tenant/branch; `windows_accounts` + `?account=` / raport `account`; Users wymusza wybór klienta (MSP) |
| Synchronizacja AD (LDAP read-only) | OK | `adldap.Fetch` + sync → `ad_users`/`ad_groups`/`ad_group_members`; UI Konektory AD |
| RSoP / lokalne LGPO | OK | `collect_gpresult` → `agent_rsop`; szablony `local_policy_templates` + `apply_local_policy` (registry/LGPO na hoście); UI `#/users/ad-rsop`; **bez zapisu na DC** |
| AD tree UI | OK | `handleADTree` → grupy + członkowie z cache LDAP; UI **users/ad-tree** |
| SmartTime trend produktywności | OK | `handleProductivityTrend` → per-day **productive_pct** (usage × reguły) + filtr `account` + UI bar chart |

## 4. DataGuard

| Funkcja | Status | Implementacja |
|---|---|---|
| Lista urządzeń / USB connect | OK | `usb_events` |
| Audyt operacji na nośnikach | OK | `usb_file_events` (USB + network shares) |
| Polityki audit/block zapisu | OK | Deny_Write (block bez listy) lub DeviceInstall AllowDeviceIDs (block + allow_list, ≥ 0.10.4) |
| ACL read/write/execute per user/AD | OK | `dataguard_acls` (+ opcj. `ad_group_id`, migr. `00049`) + device-policy; create/patch/delete → `apply_dataguard_acls`; DenyDeviceClasses + Deny_Write (machine-wide; bez per-logon SID / GPO) |
| Polityki per mapa / grupa AD | OK | Oddział/mapa + `ad_group_id` na `usb_policies`, `dataguard_device_policies`, ACL; enqueue na agentów z `logged_on` ∩ `ad_group_members` po sync LDAP; bez GPO |
| Alerty podłączenia / pliki | OK | Alert engine + notify |
| BitLocker / Firewall widok | OK | Inventory security |

## 5. HelpDesk

| Funkcja | Status | Implementacja |
|---|---|---|
| Tickety (create/list/close) | OK | CRUD + UI; `source` manual/email; **assignee/category** na patch; portal **client** create/comment; filtry status+priority |
| Kategorie + przypisanie | OK | `hd_ticket_categories` + staff; ticket `category_id` / `assignee_user_id` w API+SPA |
| Załączniki do ticketów | OK | upload (operator) + list/download dla ról z odczytem ticketów |
| IMAP auto-poller | OK | `RunIMAPPoller` + SLA due dates z default policy inboxu |
| SLA / KPI widgety | OK | due dates z polityki (`applySLADueDates`); KPI breach/aging; raport `helpdesk_sla` |
| KB / chat | OK | KB CRUD + chat threads/messages (panel); SPA `#/helpdesk/kb|chat` |
| Komunikaty z potwierdzeniem | OK | `hd_message` → tray; delivery + ACK z **interactive `windows_account`** (tray ≥ 0.12.1) |

**Kiosk + dystrybucja plików** budujemy jako produkt **Inventory** (katalog MSI/EXE, upload, bulk `deploy_msi`), nie jako HelpDesk.
Remote access jest w Inventory/Computers (operacyjny), nie jako HelpDesk.

## 6. Inne

| Funkcja | Status | Implementacja |
|---|---|---|
| Agent Windows | OK | .NET 8 mTLS OTA; tray `ArNetAgentTray` 0.12.1 (HD ACK, balloon title); `build.ps1` publikuje tray |
| Ochrona agenta przed usunięciem | OK | Auto-start + `sc failure` / failureflag + service SDDL (IU bez stop/delete) + `icacls` RX Users na katalogu instalacji (≥ 0.10.5); admin/SYSTEM nadal może odinstalować |
| Mobile MDM (light) | OK | API `mobile_devices` + tokeny + lock/wipe/unlock; UI Platforma → Mobile; **`agent-android/`** (Kotlin, Device Admin); listing Google Play poza hostingiem |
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
| 0.12.0 | **Wave A-G parity:** Syslog UDP/TCP + SNMP trap; SNMP v3 creds; check smb/pop3/imap/sql; service change alerts; MIB Browser UI; network uptime report; startup items + file_scan + uninstall_msi; asset attachments + QR codes; offline scanner; AD tree; SmartTime trend; DataGuard device classes; HelpDesk categories + attachments + IMAP poller + KPI; alert actions write_to_file/send_snmp_trap/desktop_notify/sms; browser Notification API; migracje 00039-00041 |

## Świadomie poza zakresem monorepo

Nadal **nie** obiecujemy: zapisu GPO na Domain Controller · oficjalnego listingu Google Play · kernel-mode WFP callout / pełnego TLS MITM wszystkich domen bez CA · sniffera DPI line-rate · pełnego kompilatora MIB RFC 2578.

**Wdrożone odpowiedniki:** LGPO/RSoP local · `agent-android/` w repo · PAC+local proxy+CA+deny-default · UIA enrichment · IPFIX/sFlow UDP · SMIv2 `.mib` importer · Cloud Relay dial-out.

---

Dokumentacja: [README.md](README.md) · [ADMIN-GUIDE.md](ADMIN-GUIDE.md) · [PRODUKT.md](PRODUKT.md) · [FUNKCJE.md](FUNKCJE.md) · [AUDYT-FUNKCJONALNY.md](AUDYT-FUNKCJONALNY.md) · [FEATURE-AUDIT.md](FEATURE-AUDIT.md) · [SCRIPTS.md](SCRIPTS.md) · oferta WWW: [`website/arnet/`](../website/arnet/).
