# Ar-Net Control Panel — luki pokrycia względem nVision (analiza)

**Data:** 2026-12-08 · **Panel:** ≥ 0.15.27 · **Agent:** ≥ 0.13.5  
**Metoda:** FEATURE-MATRIX / FUNKCJE / FEATURE-AUDIT / PRODUKT / CHANGELOG + routes SPA/API/agent + publiczna macierz i changelog nVision + re-audit SPA + **live console walk nVision 18.0.1698** → [NVISION-LIVE-AUDIT.md](NVISION-LIVE-AUDIT.md).  
**Cel:** co jeszcze wdrożyć, żeby **zwiększyć pokrycie** — nie powtarzać fal już domkniętych (0.12–0.15.x).

> W UI produktu **nie** używać brandu referencyjnego. Ten plik jest dokumentem analitycznym — wolno nazwać nVision jako punkt odniesienia.

---

## 1. Werdykt

Ar-Net ma **szerokie pokrycie checklisty modułowej** nVision (Network · Inventory · Users · SmartTime · DataGuard · HelpDesk · Alarmowanie): większość pozycji z publicznej tabeli „Functionality of modules” jest **OK** albo świadomie **Out** z produktowym odpowiednikiem (PAC/proxy zamiast kernel MITM, LGPO zamiast GPO DC, UIA zamiast DPI, SMIv2 zamiast pełnego MIB, Relay dial-out, `agent-android/`).

### Pokrycie per moduł (2026-12-08, po 0.15.22)

| Moduł | Checklist API | Głębokość SPA/ops | Uwagi |
|---|---|---|---|
| Network | ~99% | mocna | Ikony + właściwości **0.15.23**; wykrywanie serwisów + chipy **0.15.25**; Out: MIB RFC compiler, netTools |
| Inventory / CMDB | ~99% | mocna | WinGet + dystrybucja **0.15.17**; graf relacji **0.15.20** |
| Users / SmartTime | ~95% | mocna | Właściwości użytkownika + obecność **0.15.24**; WWW=PAC; MITM Out |
| DataGuard | ~95% | mocna | policy/ACL PATCH SPA **0.15.16** |
| HelpDesk | ~99% API | **mocna 0.15.22** | CSAT + auto-escalation SLA **0.15.22** |
| Alarmowanie / Raporty | ~95% | mocna | ~130 kinds; speech/XML Out |
| Platforma / Mobile | ~90% | dobra | Ribbon Główne + Options **0.15.21**; Play listing Out |
| Nakivo (extra) | n/a | read-only | restore później |

**FEATURE-AUDIT (Missing: 0)** dotyczy **własnej** zadeklarowanej macierzy — nie oznacza „parytetu głębokości z nVision 17/18”. Po 0.15.22 realne luki to głównie:

1. **Out** — kernel MITM / MIB RFC compiler / netTools / Play listing / speech / built-in SMTP / XML (świadomie).  
2. **Nakivo (extra)** — read-only podgląd ostatnich kopii z API; restore/testy później.  
3. **Ops polish residual** — brak substantive P2 względem checklisty publicznej (CSAT/escalation **done 0.15.22**).

**Już nie proponować ponownie (wdrożone 0.12–0.14.x):** licencja AR-…, mapy user/smart, profile agentów, smart groups/merge, compliance/Regulacje, productivity per-user + account picker, installer MSI/ZIP per client, docs operatorskie, RD cursor 0.12.4 / soft-KVM, tray + ACK, report account select, usunięcie Axence z UI, IPFIX/sFlow, Cloud Relay dial-out, PAC/deny-default, RSoP/LGPO, UIA, mega patterns, SNMP v3 GET, itd.

**Live console residuals (2026-12-08)** — szczegóły w [NVISION-LIVE-AUDIT.md](NVISION-LIVE-AUDIT.md):

1. P0 smart mapa **Connected agents** (+ OS) · **Missing agent** → **done 0.15.27**.  
2. P0 **badge’e statusu** (up/warn/down) na atlasie lokalizacji → **done 0.15.27**.  
3. ~~P1 workspace tabs (0.15.31)~~ · ~~BitLocker/app-version (0.15.30)~~ · ~~liczniki (0.15.36)~~ · ~~atlas Users/Assets + szuflada + MIB ★ (0.15.40)~~ · ~~rozpoznawanie app/WWW + suggest inventory (0.15.41)~~.

---

## 2. Źródło referencyjne (publiczne nVision)

| Źródło | Co pokrywa |
|---|---|
| [Functionality of modules](https://manual.axence.net/nvision_modules.html) | Checklist 6 modułów (discovery→SmartTime + Other) |
| [Program overview](https://manual.axence.net/program_overview.html) | Role modułów |
| [DataGuard](https://www.manual.axence.net/dataguard.html) | Hierarchia Atlas/mapa/host, media classes |
| [Reports](https://www.manual.axence.net/reports.html) / Support Reports | Spaces/folders/wizard ~130 |
| [HelpDesk product](https://axence.net/en/nvision-helpdesk) | Whistleblower, RD lock I/O, IM, asset link, PS library |
| [List of changes](https://axence.net/en/list-of-changes) | 17.0 asset↔ticket, whistleblower; 17.5 PS library, temp USB unblock, multi-screen RD; **18.0** Cloud Relay commercial, WinGet updates, report history/favorites, asset relationship reports |

---

## 3. Macierz luk (Feature | status Ar-Net | effort | priorytet)

Status: **OK** / **partial** / **missing** / **Out**. Effort: **S** &lt; ~1 tydzień · **M** 1–3 tyg. · **L** &gt; 3 tyg.  
Priorytet: **P0** sprzedaż/compliance krytyczne · **P1** wysoka wartość operatorska · **P2** parytet głębokości · **P3** nice-to-have / marketing.

### 3.1 Network

| Feature | Status | Effort | Pri | Uwagi Ar-Net |
|---|---|---|---|---|
| Discovery / mapy / checki / SNMP v1–3 / Syslog / traps / NetFlow+IPFIX+sFlow | OK | — | — | Domknięte 0.12–0.14 |
| Wykrywanie serwisów (TCP ports → checki + chipy mapy) | OK | — | — | **0.15.25**: `detect-services` device/site + `tcp_services` |
| Check summary chips / duplikaty / user+smart maps | OK | — | — | 0.14.2 + print chip **0.15.25** |
| Packet loss / packet stats (PING…) | OK | — | — | Wave 5: 4-sample ICMP + `packet_loss_pct` / `last_packet_loss_pct` |
| SNMP środowiskowe (toner/temp/wilgotność) | OK | — | — | Wave 7: `snmp_oid_profiles` (printer/UPS/environment) + apply → checki |
| Port mapping + traffic | OK | — | — | Wave 9 correlate + Wave 10 SNMP rates on port maps |
| File distribution via WMI | OK / partial | — | — | Wave 7: `file_distribute` (URL/UNC → dest); klasyczny WMI remoting Out |
| MIB full RFC 2578 compiler | Out | — | — | SMIv2 importer OK |
| Custom tools w menu mapy | OK | — | — | Wave 5: `map_context_tools` + PPM menu |
| Raport Atlas / mapa / grupa urządzeń | OK | — | — | Wave 5 uptime + Wave 11 `map_devices_by_group` |

### 3.2 Inventory

| Feature | Status | Effort | Pri | Uwagi |
|---|---|---|---|---|
| HW/SW/WU/SMART/shares/startup/tasks/keys/seats/patterns/MSI | OK | — | — | |
| Assets CRUD + CSV + załączniki + QR/Code128/protokół | OK | — | — | 0.14.2 |
| Typy assetów + własne atrybuty (schema) | OK | — | — | Wave 3 API + 0.15.8 SPA schema/edit |
| Relacje asset↔asset / user / license (NIS2) | OK | — | — | Wave 2 CRUD + report; graf SPA **0.15.20** |
| Bulk create / duplicate assets | OK | — | — | Wave 2 single + Wave 5 `duplicate-bulk` |
| Ticket ↔ asset linking | OK | — | — | Wave 2: `hd_ticket_assets` |
| File scan media/zip | OK | — | — | Wave 4: mtime/sha256/ZIP/preview |
| EXE + registry entries inventory | OK | — | — | Wave 7: `collect_exe_registry` + `inventory_exe_files` / Run keys UI |
| Offline scanner | OK | — | — | PS1 |
| Android barcode inventory + porównanie audytów | OK | — | — | Panel Wave 4/8 + `agent-android` 0.2.0 kamera/public scan; Play listing Out |
| WinGet remote software updates | OK | — | — | Wave 4 upgrade + Wave 15 `collect_winget` inventory |
| Defer deploy gdy host offline → po online | OK | — | — | Wave 3: `deploy_deferred` |

### 3.3 Users / SmartTime

| Feature | Status | Effort | Pri | Uwagi |
|---|---|---|---|---|
| Czas / app / WWW / blokady / druk / e-mail / łącze / screenshoty / score / digest / trend / AD / smart groups | OK | — | — | 0.14.x |
| WWW block depth | partial / Out | — | — | PAC+proxy+CA; kernel MITM = Out |
| Static desktop view (bez kontroli) | OK | — | — | `view_only` |
| Self-service „moja aktywność” end-user | OK | — | — | Wave 7: `#/moja-aktywnosc` + `GET /my-activity` |
| Login audit report (Users) | OK | — | — | Wave 2 kind + Wave 5 enriched columns |

### 3.4 DataGuard

| Feature | Status | Effort | Pri | Uwagi |
|---|---|---|---|---|
| USB events / file-audit / Deny_Write / AllowDeviceIDs / device classes / AD group bind | OK | — | — | Machine-wide + per-SID class ACL (0.15.0 / agent 0.13.5 HKU) |
| ACL R/W/X per user (logon SID) | OK | — | — | Wave 8–12 filters + Wave 15 NTFS + Package 3 principal device policies |
| Encrypted org USB allow / private block | OK | — | — | Wave 9 cert thumbs + Wave 11 `block_unencrypted` |
| Temporary unblock nośników | OK | — | — | Wave 3: `usb_temp_unblocks` |
| Exclude printers from audit | OK | — | — | Wave 5: `exclude_printers` |
| Central policy Atlas → mapa → AD → host | OK | — | — | Wave 8: host > mapa > oddział > tenant (+ AD enqueue) |

### 3.5 HelpDesk / Remote

| Feature | Status | Effort | Pri | Uwagi |
|---|---|---|---|---|
| Tickety / SLA / KPI / KB / chat / IMAP / categories / attachments / broadcasts ACK | OK | — | — | IMAP **PATCH 0.15.11**; KB `?q=` + `/baza-wiedzy`; seed **0.15.10** |
| Ticket ↔ host + due badges + time log | OK | — | — | **0.15.9** + `time_spent_total_min` / tenant check hosta **0.15.11** |
| Ticket → IM / Pulpit / Skrypty | OK | — | — | **0.15.9** skróty gdy host powiązany |
| Watchers / public KB | OK | — | — | **0.15.11** |
| Approvals z wskazanym approverem | OK | — | — | `approver_user_id` **0.15.11**; łańcuch `step_order` **0.15.12** |
| RD consent | OK | — | — | `require_consent` |
| RD block mouse/keyboard u użytkownika | OK | — | — | Wave 3: `block_input` |
| Multi-monitor / wybór ekranu / multi-admin session | OK | — | — | Wave 4 |
| Screen mask podczas supportu | OK | — | — | Wave 4 |
| Two-way file transfer w sesji RD | OK | — | — | Wave 3 |
| Process manager / registry edit z HD | OK | — | — | Karta hosta + skróty z ticketa **0.15.12** |
| Instant messenger agent↔operator (tray) | OK | — | — | Wave 3 + **0.15.9** historia GET na hoście |
| Whistleblower (anonimowa strona + polityka) | OK | — | — | Theme docs-public **0.15.13**; publikacja `#/sygnalista` |
| Public KB portal theme + seed | OK | — | — | `/baza-wiedzy` theme + 4 artykuły startowe **0.15.13** |
| Custom ticket fields / approvals / substitutions | OK | — | — | SPA pól + zastępstw + DELETE **0.15.11**; multi-step **0.15.12** |
| PowerShell library w HD (multi-host + historia) | OK | — | — | Hub `#/skrypty` + run z ticketa (`ticket_id`) **0.15.16** |
| SLA business-hours (due dates) | OK | — | — | `AddWorkingMinutes` + SPA BH **0.15.16** |
| WinGet fleet hub (bulk upgrade) | OK | — | — | `#/inventory/winget` **0.15.16** |
| DataGuard policy/ACL edit SPA | OK | — | — | PATCH policy + ACL edit + unblock z eventu **0.15.16** |
| Ticket screenshots (paste image) | OK | — | — | Wave 5 |
| Business cards użytkowników (tel/email/przełożony) | OK | — | — | Wave 6 |
| Watchers / public KB search | OK | — | — | **0.15.11** (było residual) |

### 3.6 Raporty / Alarmowanie / Platforma

| Feature | Status | Effort | Pri | Uwagi |
|---|---|---|---|---|
| ~20 report kinds + schedules CSV/PDF | OK | — | — | Package 3 / 0.15.0: **~130** kinds + wizard/spaces |
| Custom report wizard / spaces / favorites / history | OK | — | — | Wave 4 favorites/history + Wave 5 wizard + `report_spaces` |
| Time-window / after-hours alert conditions | OK | — | — | Wave 2: `alert_rules.quiet_hours` |
| Agent protect / OTA / Mobile MDM light / Relay | OK | — | — | Play listing = Out |
| netTools-class utilities | Out | — | — | |

### 3.7 Powiadomienia (nVision Options → Actions / Manage Actions)

Źródło: [Configure Email](https://service.axence.net/hc/en-us/articles/29517292010140-How-to-Configure-Email-Notifications-for-Alerts-in-nVision), [Action types](https://www.manual.axence.net/action_types.html), [Alert management](https://manual.axence.net/alert_management_window.html).

| Feature nVision | Status Ar-Net | Effort | Pri | Uwagi |
|---|---|---|---|---|
| Global SMTP (Return address + external host/port/auth/TLS) | OK | — | — | `server_smtp_settings` + `#/ustawienia/akcje` + `#/powiadomienia` |
| Test send | OK | — | — | `POST /settings/smtp/test` + test kanału |
| Kanał domyślny synchronizowany z SMTP serwera | OK | — | — | „Serwer SMTP (domyślny)” + subskrypcje + seed reguł bazowych (0.14.14); host-down e-mail opt-in (0.14.15) |
| MS OAuth2 SMTP | OK | — | — | 0.15.0: `auth_mode=oauth2` + XOAUTH2 (refresh token sealed) |
| Built-in SMTP server (bez zewnętrznego) | Out | — | — | Zawsze external SMTP |
| E-mail action (Manage Actions) | OK | — | — | Kanał `email` / reguła `actions: email` |
| MS Teams webhook | OK | — | — | kind `teams` + Adaptive Card |
| Slack webhook | OK | — | — | kind `slack` (0.14.14) → HTTPS webhook |
| SMS API / gateway | OK / partial | — | — | `sms_gateway` HTTPS; SMSAPI OAuth / GSM modem = Out |
| Desktop alert / tray balloon | OK | — | — | `desktop_notify` + browser Notification API |
| Write to file / outgoing SNMP trap | OK | — | — | `write_to_file`, `send_snmp_trap` |
| Quiet hours / time restriction na akcji | OK | — | — | `alert_rules.quiet_hours` |
| Delay / On event end / Repeat every N min | OK | — | — | 0.15.0: `delay_sec` / `repeat_every_min` / `on_end` + `alert_rule_fire_state` |
| Custom subject / HTML / XML / Adaptive Card template | OK / partial | — | — | 0.15.0: HTML + subject templates (`{{host}}`…); Teams card; XML Out |
| Inherited alerts Atlas→mapa→host | OK | — | — | 0.15.1: `network_map_id` / `site_id` / `device_id` + `inherit_children` |
| Speech synthesis desktop | Out | — | — | — |

---

## 4. Top 15 next (kolejność rekomendowana)

| # | Item | Status dziś | Effort | Pri | Dlaczego |
|---|---|---|---|---|---|
| 1 | **Ticket ↔ asset linking** (+ „My assets” w portalu client) | OK | — | — | Wave 2 |
| 2 | **Asset relations** (asset–asset/user/license) + raport | OK | — | — | Wave 2 |
| 3 | **Whistleblower** — publiczna strona zgłoszeń + szablon polityki | OK | — | — | Wave 2 |
| 4 | **Custom asset types + atrybuty** | OK | — | — | Wave 3: `asset_types` + attributes + SPA |
| 5 | **Bulk duplicate assets** | OK | — | — | Wave 5: `/assets/duplicate-bulk` + checkboxes |
| 6 | **RD: BlockInput lokalny** (opcjonalna blokada myszy/klawiatury użytkownika) | OK | — | — | Wave 3 done |
| 7 | **RD: file transfer** dwukierunkowy w sesji | OK | — | — | Wave 3 done |
| 8 | **Tray IM** (dwukierunkowy chat operator↔użytkownik) | OK | — | — | Wave 3 done |
| 9 | **Temporary USB unblock** (+ audit TTL) | OK | — | — | Wave 3: `usb_temp_unblocks` |
| 10 | **Defer / retry deploy** po online + UX | OK | — | — | Wave 3: `deploy_deferred` + heartbeat promote |
| 11 | **Report pack expansion** (mapa/Atlas scope, login audit, asset ops) — bez pełnego wizard | OK | — | — | Wave 2 kinds + Wave 5 wizard/spaces |
| 12 | **Alert quiet hours / time window** | OK | — | — | Wave 2: `quiet_hours` |
| 13 | **HD PowerShell library UX** (multi-host + historia z `#/scripts`) | OK | — | — | Wave 3 done |
| 14 | **File scan metadata + ZIP listing + preview** | OK | — | — | Wave 4 |
| 15 | **Android inventory barcode** (audyt vs panel + diff) | OK / partial | — | — | Wave 4 + Wave 8 compare; full app later |

**Runner-upy (P2–P3):** Play listing MDM. Toolbar mapy + CMDB attr schema → **0.15.8**. (Package 3 + 3b + Android scanner 0.2.0; cert USB trust Wave 9/11 already OK.)

---

## 5. Fale wdrożeń 2–4

*(Fala 1 = już dostarczone 0.12–0.14.x — nie powtarzać.)*

### Fala 2 — Compliance + CMDB + HD context (≈ 4–6 tyg., P0–P1)

1. Asset relations + typy/atrybuty + bulk duplicate. → **done 2026-12-08**: relations CRUD + duplicate + report; SPA schema atrybutów + edycja wartości (0.15.8).  
2. Ticket↔asset + My assets (client). → **done 2026-12-07** (`hd_ticket_assets`, `/assets/mine`).  
3. Whistleblower page (public + tenant policy PDF/ACK — spójne z `#/regulacje`). → **done 2026-12-07** (`/sygnalista`, policy + inbox; ACK via compliance notice seed).  
4. Alert quiet hours. → **done 2026-12-07** (`alert_rules.quiet_hours`).  
5. Report kinds: asset relations/ops, login audit, scope po `network_map_id`. → **done 2026-12-07**.

### Fala 3 — Remote / HelpDesk depth — **done 2026-12-07** (migracja `00070`, agent **0.12.6**)

1. RD BlockInput + file transfer. → **done** (`block_input`, `remote_file_transfers`, `remote_control`).  
2. Tray bidirectional IM. → **done** (`hd_im`, `hd_tray_im_messages`, `/agents/{id}/im`, agent `/helpdesk/im`).  
3. HD ↔ Scripts library (multi-run + historia). → **done** (`script_run_batches`, `/scripts/runs`, multi-select SPA).  
4. Temporary DataGuard unblock. → **done** (`usb_temp_unblocks` + heartbeat `temp_unblocks`).  
5. Defer MSI deploy policy. → **done** (`deploy_deferred` + promote on heartbeat).  
6. Custom asset types + attributes. → **done** (`asset_types` / `asset_type_attributes`).

### Fala 4 — Depth & mobile inventory — **done 2026-12-07** (migracja `00071`, agent **0.12.7**)

1. File scan metadata/preview. → **done** (mtime/sha256/mime/ZIP/preview + `/file-scan-results`).  
2. Android **inventory** barcode. → **done** (panel `mobile_inventory_scans` + match do assets; MDM app remain light).  
3. RD multi-monitor / multi-admin polish + screen mask. → **done** (`monitor_index`, `multi_admin`, screen mask overlay).  
4. Encrypted USB org allow (best-effort). → **done** (`allow_encrypted_removable`).  
5. WinGet **and** report favorites/history. → **done** (`winget_upgrade` + `report_favorites` / history API).

### Fala 5 — Ops polish — **done 2026-12-07** (migracja `00072`, agent **0.12.8**)

1. Packet-loss % (ICMP 4-sample) + UI. → **done** (`packet_loss_pct`, `last_packet_loss_pct`).  
2. Map custom tools (PPM menu). → **done** (`map_context_tools`).  
3. Report wizard + spaces. → **done** (SPA 3-step wizard + `report_spaces`).  
4. HD process manager. → **done** (`process_list` / `process_kill` + zakładka Procesy).  
5. Ticket paste screenshot. → **done** (clipboard image → attachment).  
6. Exclude printers from USB audit. → **done** (`exclude_printers`).  
7. Report map/branch scope + login_audit depth + map uptime %. → **done**.  
8. Alert quiet-hours PATCH/edit + tests. → **done**.  
9. Bulk asset duplicate. → **done** (`/assets/duplicate-bulk`).

### Fala 6 — HelpDesk advanced — **done 2026-12-07** (migracja `00073`, agent **0.12.9**)

1. Custom ticket fields. → **done** (`hd_ticket_field_defs` / values).  
2. Approval paths. → **done** (`hd_ticket_approvals` + decide).  
3. Substitutions (assignee vacation). → **done** (`hd_ticket_substitutions`).  
4. Registry editor from HD. → **done** (`registry_read` / `registry_write` + zakładka Rejestr).  
5. AD business cards. → **done** (`#/users/wizytowki` + contact columns).

### Fala 7 — Depth (SNMP / portal / EXE / file push) — **done 2026-12-07** (migracja `00074`, agent **0.13.0**)

1. SNMP environmental OID profiles (printer/UPS/environment). → **done** (`snmp_oid_profiles` + apply).  
2. Self-service „moja aktywność”. → **done** (`#/moja-aktywnosc`, `/my-activity`).  
3. EXE + Run-key inventory. → **done** (`collect_exe_registry`, host tab EXE / Run).  
4. File distribute (WMI-copy thin). → **done** (`file_distribute` URL/UNC → dest).  
5. Full Android scanner app. → **done** (`agent-android` 0.2.0, panel 0.15.2).

### Fala 8 — Atlas / audit / reports — **done 2026-12-07** (migracja `00075`)

1. DataGuard Atlas hierarchy (host > mapa > oddział > tenant). → **done** (`usb_policies.network_map_id` / `agent_id`).  
2. ACL apply-on-logon (thin per-SID). → **done** (`apply_on_logon` + activity trigger).  
3. Mobile inventory audit compare. → **done** (`/inventory/mobile-scans/compare` + `audit_label`).  
4. Report pack +4. → **done** (`exe_inventory`, `snmp_oid_status`, `mobile_inventory_audit`, `port_map_summary`).

### Fala 9 — Depth (USB cert / port corr / reports / audits) — **done 2026-12-07** (migracja `00076`, agent **0.13.1**)

1. Encrypted USB cert thumbprint trust. → **done** (`encrypted_cert_thumbprints` + agent BitLocker WMI).  
2. Port map ↔ host auto-correlation. → **done** (`/network/port-maps/correlate`).  
3. Report pack +5. → **done** (`helpdesk_aging`, `software_seats`, `traps_summary`, `dataguard_acl_summary`, `smarttime_top_users`).  
4. Mobile inventory audit sessions (panel). → **done** (`mobile_inventory_audits`).  
5. Full Android scanner app. → **done** (`agent-android` 0.2.0; Play listing Out).

### Fala 10 — Depth (port traffic / ACL host / trap alerts / reports) — **done 2026-12-07** (migracja `00077`)

1. Port map + SNMP traffic rates. → **done** (`attachPortTrafficRates`, `/network/port-maps/traffic`).  
2. DataGuard ACL host/map/path scope. → **done** (`agent_id`, `network_map_id`, `path_prefix`, `deny_paths`).  
3. SNMP trap → alert rules. → **done** (`event_type=snmp_trap`, `match_oid_prefix`).  
4. Report pack +10. → **done** (ops/network kinds incl. syslog/netflow/file_scan/approvals/scripts).  
5. Smart-map agent latency from linked devices. → **done**.  
6. Full Android scanner app. → **done** (0.15.2).

### Fala 11 — Depth (USB plain block / path filter / reports) — **done 2026-12-07** (migracja `00078`, agent **0.13.2**)

1. Block unencrypted USB. → **done** (`usb_policies.block_unencrypted` + agent BitLocker gate).  
2. File-audit path prefix filter. → **done** (`?path_prefix=` + SPA).  
3. Report pack +15 (compliance/HD/inventory/ops/map groups). → **done**.  
4. Full Android scanner app. → **done** (0.15.2).  

5. ~130 literal nVision report templates / kernel MITM / MIB compiler. → **Out** (see §6).

### Fala 12 — Depth (ACL path push / CMDB-HD-network reports) — **done 2026-12-07** (migracja `00079`, agent **0.13.3**)

1. ACL path_prefix/deny_paths → agent file-audit filters. → **done**.  
2. Report pack +10 (asset attrs/types, HD fields, WinGet, traps OID, after-hours, patterns, AD members, sites, license keys). → **done**.  
3. Full Android scanner app. → **done** (0.15.2).  

4. Literal ~130 templates / kernel MITM / MIB compiler. → **Out**.

### Fala 13 — Residual depth reports — **done 2026-12-07** (migracja `00080`)

1. Print cost / productivity rules / MDM commands / quiet hours / map tools / local policy / alert catalog. → **done**.  
2. Full Android scanner app. → **done** (0.15.2).  

3. Literal ~130 templates / kernel MITM / MIB compiler. → **Out**.

### Fala 14 — Inventory residuals + site smart map — **done 2026-12-07** (migracja `00081`)

1. Report pack +17 (RD transfers, HD gaps/time/backlog/subst, CMDB/ops/AD/MIB/audit…). → **done**.  
2. ACL summary path/host/map columns. → **done**.  
3. Site → smart map (device_type groups). → **done**.  
4. Full Android / kernel MITM / MIB compiler / literal ~130. → **Out/deferred**.

### Fala 15 — Optional polish (WinGet list / NTFS ACL) — **done 2026-12-07** (migracja `00082`, agent **0.13.4**)

1. WinGet inventory list. → **done** (`collect_winget`, `inventory_winget_packages`, SPA tab).  
2. NTFS path ACL via `icacls` on `path_prefix` / `deny_paths`. → **done** (best-effort in `apply_dataguard_acls`).  
3. Report pack +2 (`winget_inventory`, `dataguard_ntfs_paths`). → **done**.  
4. Server SMTP (Options → Actions → Email). → **done** (`server_smtp_settings`, migracja `00083`, `#/ustawienia/akcje` + `#/powiadomienia`).  
5. Full Android / kernel MITM / MIB compiler / literal ~130. → **Out/deferred**.

### Fala 16 — Business hours + trap OID labels — **done 2026-12-07** (migracja `00084`)

1. Activity `business_hours` on policy + SPA + after-hours report. → **done**.  
2. SNMP trap `oid_label` from MIB catalog + SPA column. → **done**.  
3. Report pack +4 (`business_hours_config`, `winget_upgrades_due`, `smtp_server_status`, `trap_oid_labeled`). → **done**.  
4. Full Android inventory scanner app. → **done** (`agent-android` 0.2.0; Play listing Out).

### Fala 17 — Notifications polish — **done 2026-12-07** (migracja `00085`, panel **0.14.14**)

1. `email`/`smtp` kind parity + dispatcher AAD fallback. → **done**.  
2. SPA cache-bust (`app.js?v=` stuck on 0.14.7). → **done**.  
3. Server SMTP → default channel + baseline alert rules seed. → **done**.  
4. Slack webhook channel in SPA. → **done**.  
5. MS OAuth2 / HTML templates / alert delay-repeat / inherited map alerts. → **done 0.15.0–0.15.1** (OAuth2+HTML+delay/repeat/on_end; Atlas→map→host scope 0.15.1).

### Package 3 — UX + deferred backlog — **done 2026-12-07** (migracje `00087`/`00088`, panel **0.15.0**, agent **0.13.5**)

1. SmartTime UX Pakiet 3 (KPI / prodBar / dayGrid / landinge / hub raportów). → **done**.  
2. Report pack ~130 kinds. → **done**.  
3. Alert delay/repeat/on_end + HTML email templates + MS OAuth2 SMTP. → **done**.  
4. USB device-class ACL per-SID (logon hive) + OTA agent 0.13.5. → **done**.  
5. Kernel MITM / MIB compiler / netTools. → **Out** (bez zmiany).

### Package 3b — Atlas-inherited alert scope — **done 2026-12-07** (migracja `00089`, panel **0.15.1**)

1. `alert_rules.network_map_id` / `site_id` / `device_id` / `inherit_children`. → **done**.  
2. Engine match: tenant-wide · map members · site · host (+ branch inherit). → **done**.

**Coverage stop / remaining (świadomie):**
- Kernel MITM / MIB RFC compiler / netTools product — **Out**.
- Official Google Play MDM listing — **Out** (APK w monorepo).
- Encrypted USB cert trust — **done** Wave 9/11 (wcześniej mylnie w stop-liście).

---

## 6. Out of scope (krótko)

Świadomie **nie** budować jako „Missing”:

| Out | Produktowy odpowiednik / uzasadnienie |
|---|---|
| Pełny TLS MITM / kernel WFP callout / DPI line-rate | PAC + lokalny proxy + CA + deny-default + UIA |
| Zapis GPO na Domain Controller | RSoP inventory + local LGPO/registry |
| Oficjalny listing Google Play MDM | `agent-android/` w monorepo; hosting sklepu poza |
| Pełny kompilator MIB RFC 2578 | Importer SMIv2 subset |
| netTools jako osobny produkt | Poza monorepo |
| Pełne Apple/iOS MDM / Play enterprise suite | Poza zakresem Windows-first MSP |

---

## 7. Metryka pokrycia (orientacyjna)

| Warstwa | Ocena |
|---|---|
| Checklist modułowa (czy „jest pozycja”) | **~90%+** OK względem tabeli publicznej |
| Głębia UX / CMDB / HD 17–18 | **~85–90%** po Falach 2–17 (Out/deferred wyłączone) |
| Alarmowanie / powiadomienia (sekcja 3.7) | **~97%** baseline MSP; OAuth2/szablony/delay/map-inherit = done (0.15.1) |
| Świadome Out | Udokumentowane; nie liczyć jako dług |

Po 0.15.22 głębokość MSP ≈ **~99%+** checklisty publicznej (Out wyłączone). Świadome Out: MITM / MIB / netTools / Play listing / speech / built-in SMTP / XML. Nakivo = extra monitoring (read-only). Residual checklistowy: brak (Out + Nakivo restore).

### Fala 18 — Depth residual ops (0.15.16) — **done 2026-12-08**

1. SLA business-hours due dates + SPA. → **done**.  
2. PowerShell/library run from ticket + ticket event. → **done**.  
3. WinGet fleet hub + bulk upgrade. → **done**.  
4. DataGuard policy PATCH + ACL edit + USB event temp unblock. → **done**.

### Fala 19 — Software distribution depth (0.15.17) — **done 2026-12-08**

1. Named tasks + host picker + EXE/MSI args. → **done**.  
2. Bulk defer offline + deferred panel. → **done**.  
3. Retry failed / cancel queued. → **done**.  
4. WinGet fleet → shared batch in distribution tasks. → **done**.

### Fala 20 — KB + approval templates (0.15.18) — **done 2026-12-08**

1. KB categories + public/SPA filter. → **done**.  
2. Helpful ratings on public portal. → **done**.  
3. Approval workflow templates + apply on ticket. → **done**.

### Fala 21 — Nav UX (0.15.19) — **done 2026-12-08**

1. Lewe menu zawsze w pełni rozwinięte (items + tree + more; bez „Więcej/Mniej”). → **done**.  
2. Re-audit SPA: wszystkie pozycje `NAV_GROUPS_OPS` / client / admin mają handler w `render()` (brak martwych linków). → **done**.

### Fala 22 — CMDB relation graph (0.15.20) — **done 2026-12-08**

1. `GET /assets/relation-graph` (root/depth/limit, nodes+edges). → **done**.  
2. SPA `#/assets/graf` — force layout SVG, filtry typów, korzeń z detalu zasobu. → **done**.  
3. Nav Inventory + landing tile; dedupe Sygnalista w zawsze-rozwiniętym menu. → **done**.

### Fala 23 — Main ribbon + Options depth (0.15.21) — **done 2026-12-08**

1. Ribbon Główne action groups (HelpDesk · Admin · Raporty · Inventory · DataGuard · Wydruki · Compliance) + Narzędzia + Informacje. → **done**.  
2. Global search Ctrl+G. → **done**.  
3. Opcje: Skaner plików (`#/ustawienia/skaner` → file-scan-policy). → **done**.  
4. Opcje: tray modes always/alarms/minimized + minimize-to-tray. → **done**.  
5. Połączenie z serwerem / Konfiguracja usług (thick-client) → **Out** (SPA). Uwierzytelnianie → MFA/IP allowlist.

### Fala 24 — HelpDesk CSAT + SLA escalation (0.15.22) — **done 2026-12-08**

1. CSAT 1–5 na ticketach resolved/closed + KPI. → **done**.  
2. Auto-eskalacja SLA (respond/resolve) + notify `hd_sla_escalation` + przycisk Eskaluj. → **done**.  
3. Migracja `00098`. → **done**.

### Fala 25 — Network map icons + device properties (0.15.23) — **done 2026-12-08**

1. Typed icons (Firewall/NAS/Switch/Printer/Windows/Server) + badges. → **done**.  
2. Klik węzła mapy / smart map → `#/siec/urzadzenie/{id}`. → **done**.  
3. Właściwości: gauges agenta, edycja podstawowych, NIC/SNMP, historia, zdalny dostęp. → **done**.  
4. API `GET/PATCH /network/devices/{id}`. → **done**.

### Fala 26 — Users properties + Activity depth (0.15.24) — **done 2026-12-08**

1. `#/users/uzytkownik/{account}` — hub właściwości (KPI · hosty · AD · naruszenia). → **done**.  
2. `#/users/obecnosc` — zalogowani teraz. → **done**.  
3. Filtr konta na wydruki/łącze/ekrany/e-mail/naruszenia + cross-linki. → **done**.  
4. Smart groups Edytuj (PUT) · lightbox screenshotów · ROUTE_META Users. → **done**.

### Fala 27 — Network service detection (0.15.25) — **done 2026-12-08**

1. `POST /network/devices/{id}/detect-services` — skan `tcp_services` + seed checków z `last_ok`. → **done**.  
2. `POST /network/sites/{id}/detect-services` — batch (max 100, default 40). → **done**.  
3. SPA „Wykryj serwisy” (lista / właściwości / checki / lokalizacja) + chip `print`. → **done**.

### Re-audit zakładek SPA (2026-12-08)

| Grupa | Pozycje (ops) | Wired | Uwagi UX |
|---|---|---|---|
| AdminCenter | Przegląd | OK | |
| Network | hub + 8 tree + 2 more | OK | MIB browser = SMIv2 subset |
| Inventory | 7 + offline + winget + offline | OK | Dystrybucja depth 0.15.17 |
| Users | hub + 7 more | OK | Redirect → `#/users/podsumowanie` |
| DataGuard | hub + ACL + device-policy | OK | |
| HelpDesk | hub + tickety/nowy + 3 tree + 9 more | OK | Sygnalista tylko tu (bez duplikatu w Platforma) |
| Alarmowanie | hub + zdarzenia + powiadomienia + raporty | OK | |
| Backup | Nakivo | OK | read-only; restore Out |
| Platforma | agenci · skrypty · profile · regulacje · mobile · o-programie · produkt | OK | |
| Administracja (admin) | klienci · loginy · audyt · IP | OK | |
| Mobile hamburger | — | OK | `nav-open` zostaje; treść panelu zawsze expanded |

---

## 8. Mapy / Agenty / Dystrybucja (analiza vs UI nVision)

Porównanie z zrzutami ekranu (mapa urządzeń · mapa „Podłączone agenty” · okno „Zadania dystrybucji”). W produkcie Ar-Net **bez** brandu referencyjnego.

### 8.1 Mapa urządzeń (grupy Firewall / NAS / Switch / Printer)

| Element nVision | Ar-Net | Gap | Pri |
|---|---|---|---|
| Węzeł: ikona + **latency ms** + badge protokołu (SNMP) | Typed icons + latency + svc-chips + SNMP badge **0.15.23** | — | — |
| Etykieta: **hostname/DNS** nad IP (IP jako secondary) | `display_name` + secondary IP | — | — |
| Smart boxy po typie urządzenia | Grupy smart map (Firewall/NAS/Switch/Printer/…) | — | — |
| Klik → właściwości urządzenia | `#/siec/urzadzenie/{id}` (CPU/RAM/NIC/SNMP/checki) **0.15.23** | — | — |
| Toolbar edycji mapy | Drag + siatka + align/center/compact + zapis | OK (0.15.8) | P3 |

### 8.2 Mapa „Podłączone agenty” (grupy Windows 10 / 11)

| Element nVision | Ar-Net przed luką | Gap | Pri |
|---|---|---|---|
| Osobna smart mapa agentów online | Smart map `source=connected_agents` + UI **0.15.27** | — | — |
| Grupowanie po OS (Win10 / Win11) | `group_by=os` na mapie agentów **0.15.27** | — | — |
| Smart mapa „Brak agenta” | `source=missing_agent` **0.15.27** | — | — |
| Badge’e up/warn/down na atlasie | Sites/tree counts + SPA pills **0.15.27** | — | — |
| Hostname + IP + latency na chipie | Smart map agent nodes + latency z powiązanego checka | — | — |

### 8.3 Zadania dystrybucji (MSI/EXE)

| Element nVision | Ar-Net | Gap | Pri |
|---|---|---|---|
| Lista zadań z postępem % i stanem | OK — `GET /msi-distribution-tasks` + progress | — | — |
| Grupy „W trakcie” / „Ukończone” | OK | — | — |
| Retry failed / cancel queued | OK **0.15.17** | — | — |
| Defer offline + panel odłożonych | OK **0.15.17** | — | — |
| Nazwa zadania + wybór hostów | OK **0.15.17** | — | — |
| EXE vs MSI args UX | OK **0.15.17** (presets + catalog default_args) | — | — |
| WinGet w liście zadań | OK **0.15.17** (batch_id z fleet) | — | — |
| OTA canary/staged | `#/aktualizacje/ota` + `agent-rollouts` | Osobny tor (nie mieszać z MSI) | — |

### 8.4 Status wdrożenia (ta fala Network polish)

| Item | Status |
|---|---|
| FEATURE-GAP sekcja 8 | done |
| `display_name` + hostname preference na mapie/liście | done |
| svc-chips + latency na węzłach mapy lokalizacji | done |
| Wykrywanie serwisów (`detect-services`) + seed chipów | done **0.15.25** |
| Typed icons + SNMP/OS/offline badges | done **0.15.23** |
| Klik mapy → właściwości (`GET/PATCH /network/devices/{id}`) | done **0.15.23** |
| Smart map detail: agenci + grupowanie OS / device_type | done |
| UI „Zadania dystrybucji” + API batch `deploy_msi` | done |
| Retry / cancel / defer / naming / EXE UX / WinGet batch | done **0.15.17** |
| Packet-loss % / custom tools na mapie | done (Wave 5) |
| Toolbar mapy align/center/compact | done (0.15.8) |
| CMDB attribute schema SPA + asset detail edit | done (0.15.8) |
| `security_summary` / `login_audit` filtr kont Windows | done (0.15.8) |

---

## Powiązane

- [FEATURE-MATRIX.md](FEATURE-MATRIX.md) — status wdrożenia  
- [FEATURE-AUDIT.md](FEATURE-AUDIT.md) — audyt własnej macierzy  
- [FUNKCJE.md](FUNKCJE.md) · [PRODUKT.md](PRODUKT.md) · [CHANGELOG.md](CHANGELOG.md)
