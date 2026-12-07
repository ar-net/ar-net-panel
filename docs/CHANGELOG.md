# Ar-Net Control Panel — Changelog

Najnowsze wpisy na górze. Aktualizuj ten plik przy każdym wdrożeniu funkcji (panel lub agent).

## 0.15.6 — 2026-12-08 (never-lock all panel accounts)

- Wszystkie znane konta panelu: bez blokady i bez rate limitu login/MFA.
- Rate limit IP zostaje tylko dla nieznanych e-maili.

## 0.15.5 — 2026-12-08 (admin never-lock)

- Rola `admin`: brak blokady (rozszerzone w 0.15.6 na wszystkie role).

## 0.15.4 — 2026-12-07 (Nakivo read-only monitoring)

- Nakivo wraca jako **extra**: podgląd ostatnich kopii z API Directora.
- Bez zmiany ustawień jobów; restore później; admin = połączenie API + sync odczytu.

## 0.15.3 — 2026-12-07 (password hash guard)

- Migracja `00090`: trigger blokuje raw UPDATE `password_hash`; `admin reset-password` wymaga `--force`.
- Install assert: po update hashe haseł muszą zostać bez zmian.
- Raport aktywności logowań: SQL bez nieistniejącego `e.details`.
- **Nakivo (extra):** podgląd ostatnich kopii z API (read-only); bez zmiany ustawień jobów; restore później.

## 0.15.2 — 2026-12-07 (Android inventory scanner)

- `POST /api/v1/mobile/public/inventory/scan` — barcode z enrolled Android → `mobile_inventory_scans`.
- `agent-android` 0.2.0: zakładka Inventory (kamera ML Kit + ręczne).

## 0.15.1 — 2026-12-07 (Atlas alert inherit + agent 0.13.5)

- Migracja `00089`: zakres reguł alertów mapa / lokalizacja / urządzenie + `inherit_children`.
- Agent OTA **0.13.5**: USB device-class ACL per-SID (HKU) na logon.

## 0.15.0 — 2026-12-07 (Package 3 — UX SmartTime + reports ~130 + alerts/SMTP/USB)

### Phase 1 — UX Pakiet 3
- SmartTime: KPI hero, stacked `prodBar`, `dayGrid` na podsumowaniu / produktywności / czasie pracy / trendzie.
- Landinge Network / Inventory / HelpDesk / Alarmowanie / Users: „Co dalej” + KPI.
- Hub raportów: grupy Activity / Sieć / Security / Inventory / HD.

### Phase 2 — Raporty ~130
- +34 kinds (96→130): migracja `00087`, `kinds.go`, `package3_rows.go`, `REPORT_KINDS`, test floor ≥130.

### Phase 3 — Alerty / SMTP
- `alert_rules`: `delay_sec` / `repeat_every_min` / `on_end` + szablony HTML (`email_subject_tpl`, `email_body_html`); `alert_rule_fire_state`.
- `SendEmail`: multipart HTML + Microsoft OAuth2 XOAUTH2 (`auth_mode=oauth2` na `server_smtp_settings`, migracja `00088`).
- SPA: pola delay/repeat/on-end/szablon + OAuth tenant/client/refresh.

### Phase 4 — USB per-SID
- `dataguard_device_policy_principals` + API CRUD; logon enqueue z payloadem principal; agent `DeviceClassBlocker` Removable Storage w HKU\{SID}.

### Docs / Out
- FEATURE-GAP: Phase 2–4 done; Kernel MITM / MIB compiler / netTools pozostają Out.
- Host-down e-mail opt-in (0.14.15 / migracja `00086`) zachowane.

## 0.14.15 — 2026-12-07 (Host-down e-mail opt-in)

### Alarmowanie / Powiadomienia
- E-maile o niedostępności hosta wyłączone domyślnie: `agent_offline` / `check_down` / `network_down` usunięte z `DefaultSubscribeEvents`, pominięte w seedzie SMTP, migracja `00086` wyłącza istniejące `alert_rules` i kasuje subskrypcje e-mail tych zdarzeń.
- Alerty w panelu oraz kanały nie-e-mail bez zmian; ponowne włączenie: reguła + subskrypcja e-mail w `#/powiadomienia`.

## 0.14.14 — 2026-12-07 (Notifications polish)

### Alarmowanie / Powiadomienia
- `notification_channels.kind` accepts `email` again (legacy `smtp` kept); dispatcher opens both AAD tags.
- Server SMTP upsert seeds baseline `alert_rules` (offline / check_down / network_down / RPO / USB) when none exist.
- SPA: Slack webhook channel; SMTP card TLS note; kind labels; cache-bust fix for `app.js?v=` (was stuck on 0.14.7).
- Prod: `noreply@…` via `poczta63763.alano.pl:465` (cert-valid SSL); channel „Serwer SMTP (domyślny)”.

### Deferred (notifications)
- MS OAuth2 SMTP; HTML/custom message templates; action delay/repeat à la nVision alert timing; built-in SMTP server.

## 0.14.13 — 2026-12-07 (Wave 16 — business hours + trap labels)

### Activity / SmartTime
- `activity_policies.business_hours` (JSON: days ISO 1–7, start_min/end_min) — migracja `00084`.
- GET/PUT `/activity/policy` + SPA Polityka: dni Pn–Nd, okno HH:MM (Europe/Warsaw).
- Raport `after_hours_apps` używa godzin pracy tenanta (zamiast sztywnego 7–19 / weekend).

### Network
- `GET /network/traps` zwraca `oid_label` z `network_mibs.oid_tree`; kolumna w SPA SNMP traps.

### Reports
- New kinds (+4): `business_hours_config`, `winget_upgrades_due`, `smtp_server_status`, `trap_oid_labeled`.

### Deferred
- Full Android inventory scanner app — later.

## 0.14.12 — 2026-12-07 (Wave 15 polish + server SMTP)

### Inventory / Agent 0.13.4
- `collect_winget` — inventory WinGet (`winget list` + available upgrades) → `inventory_winget_packages`.
- SPA host tab **WinGet** + `GET /agents/{id}/winget-inventory` / `POST …/winget/collect`.
- Upgrade z listy nadal przez istniejące `winget_upgrade`.

### DataGuard
- NTFS path ACL: `apply_dataguard_acls` stosuje `icacls` dla `path_prefix` (grant R/W/X) i `deny_paths` (deny write) per principal (agent ≥ 0.13.4).
- ACL UI pokazuje Path / Deny; raport `dataguard_ntfs_paths`.

### Notifications (server SMTP)
- Global SMTP: `GET|PUT /settings/smtp` + `POST /settings/smtp/test` (migracja `00083`).
- UI: Ustawienia → Akcje oraz `#/powiadomienia` — Return address, host/port/auth/TLS, test wysyłki.
- Zapis synchronizuje kanał „Serwer SMTP (domyślny)” dla reguł alertów.
- Channel create accepts `sms_gateway` / `snmp_trap` (API parity with SPA).

### Reports
- New kinds (+2): `winget_inventory`, `dataguard_ntfs_paths` (migration `00082`).

## 0.14.11 — 2026-12-07 (Wave 14 depth)

### Reports / Network / DataGuard
- Report pack +17: RD file transfers, HD broadcast gaps/time log/backlog/substitutions, assets by type,
  barcode scans, system errors, commands ops, bandwidth-by-process, alert action log, AD sync,
  DataGuard device policy, MIB OID catalog, audit log export (migration `00081`).
- `dataguard_acl_summary` includes host/map/`path_prefix`/`deny_paths`.
- Site map: “Smart mapa z lokalizacji” creates device_type-grouped smart map with site members.

## 0.14.10 — 2026-12-07 (Wave 13 depth)

### Reports
- New kinds (+7): `print_cost_summary`, `productivity_rules`, `mobile_mdm_commands`,
  `quiet_hours_rules`, `map_context_tools`, `local_policy_apply`, `alert_rules_catalog`.
- Migration `00080_wave13_depth`.

## 0.14.9 — 2026-12-07 (Wave 12 depth)

### DataGuard / Agent 0.13.3
- ACL `path_prefix` / `deny_paths` pushed in `apply_dataguard_acls` payload; agent file-audit filters events accordingly.

### Reports
- New kinds (+10): `asset_attributes`, `asset_types_catalog`, `hd_custom_fields`, `winget_commands`,
  `trap_oid_detail`, `after_hours_apps`, `software_patterns`, `ad_group_members`,
  `network_sites_summary`, `license_keys`.
- Migration `00079_wave12_depth`.

## 0.14.8 — 2026-12-07 (Wave 11 depth)

### DataGuard / Agent 0.13.2
- `usb_policies.block_unencrypted` — Deny_Write until BitLocker-protected (optionally thumbprint-trusted) removable media is present.
- File-audit API/UI path filter: `GET /dataguard/file-events?path_prefix=`.

### Reports
- New kinds (+15): `compliance_acks`, `whistleblower_inbox`, `startup_items`, `registry_inventory`,
  `screenshot_summary`, `hd_broadcasts`, `hd_chat_summary`, `mobile_mdm_summary`,
  `agent_rollouts`, `check_failures`, `msi_catalog`, `offline_scans`,
  `remote_sessions`, `im_messages`, `map_devices_by_group`.
- Migration `00078_wave11_depth`.

## 0.14.7 — 2026-12-07 (Wave 10 depth)

### Network
- Port maps enriched with SNMP if counter rates (`traffic.in_mbps` / `out_mbps`); `GET /network/port-maps/traffic`.
- Unique `(device_id, if_index)` for port-map UPSERT.
- Smart-map agent nodes inherit ICMP latency from devices linked via Wave 9 correlate (`meta.linked_agent_id`).

### DataGuard
- ACL host bind: `dataguard_acls.agent_id` — push only to that agent; logon ACL respects host scope.
- ACL Atlas extras: `network_map_id`, `path_prefix`, `deny_paths` (panel audit scope).

### Alarmowanie
- Event type `snmp_trap` + `match_oid_prefix` on alert rules; trap ingest/UDP receiver fires matching rules.

### Reports
- New kinds: `port_traffic`, `deploy_msi_status`, `usb_temp_history`, `deferred_deploys`, `agent_online_summary`,
  `syslog_summary`, `netflow_summary`, `file_scan_summary`, `hd_approvals_pending`, `script_runs_summary`.
- Migration `00077_wave10_depth`.

## 0.14.6 — 2026-12-07 (Wave 9 depth)

### DataGuard / Agent 0.13.1
- Encrypted USB org trust: `usb_policies.encrypted_cert_thumbprints` (BitLocker cert allowlist).
- Agent clears Deny_Write for encrypted USB only when allowlist is empty **or** a matching volume cert thumbprint is present.

### Network
- `GET|POST /network/port-maps/correlate` — device↔agent hostname/IP suggestions; apply writes `meta.linked_agent_*` and fills peers from notes.

### Inventory
- Mobile audit sessions: `mobile_inventory_audits` + `GET|POST /inventory/mobile-audits`.

### Reports
- New kinds: `helpdesk_aging`, `software_seats`, `traps_summary`, `dataguard_acl_summary`, `smarttime_top_users`.
- Migration `00076_wave9_depth`.

## 0.14.5 — 2026-12-07 (Wave 8 Atlas / audit / reports)

### DataGuard
- USB policy Atlas hierarchy: `agent_id` / `network_map_id` on `usb_policies`; heartbeat resolves host > map > branch > tenant.
- ACL `apply_on_logon`: re-queue `apply_dataguard_acls` when Activity reports a matching Windows session.

### Inventory
- Mobile barcode `audit_label` + `GET /inventory/mobile-scans/compare` (only A / only B / both).

### Reports
- New kinds: `exe_inventory`, `snmp_oid_status`, `mobile_inventory_audit`, `port_map_summary`.
- Migration `00075_wave8_atlas`.

## 0.14.4 — 2026-12-07 (Wave 7 depth)

### Network
- SNMP environmental OID profiles (`snmp_oid_profiles`): printer toner, UPS battery, environment sensors.
- `GET /network/snmp-oid-profiles` + `POST …/{id}/apply` creates `snmp_oid` checks on a device.
- SPA: device checks → „Profil OID…”.

### Users / SmartTime
- Self-service portal `#/moja-aktywnosc` + `GET /my-activity` (windows_accounts scope).

### Inventory / Agent 0.13.0
- `collect_exe_registry` → `inventory_exe_files` + `inventory_registry_entries` (Program Files EXE + Run keys).
- Host tab **EXE / Run**; `file_distribute` (URL or UNC/local → dest_path) as WMI-copy thin slice.
- Migration `00074_wave7_depth`.

## 0.14.3 — 2026-12-07 (SmartTime + per-client agent packages)

### SmartTime / Users
- Filtr `?account=` (operator) + self-scope klienta na Activity: apps/WWW/czas/summary/score/trend/raporty.
- `GET /activity/accounts` — lista kont Windows do pickera UI.
- Apps/WWW: kolumny `level` + `category` z reguł produktywności.
- Trend: prawdziwy `productive_pct` (usage × reguły) zamiast active/idle; filtr per user.
- Raporty: pole `account` + kategorie w CSV WWW/app/produktywność.
- SPA: picker użytkownika w Podsumowanie/Czas/Aplikacje/WWW/Produktywność/Trend/Raporty.

### Agent packages (per client)
- Personalized installer per tenant: `GET /api/v1/clients/{id}/agent-installer.msi` and `.zip`.
- ZIP injects `install-config.json` + `Install-Client.cmd` (server_url, license_key, optional pin).
- MSI patches fixed-width WiX placeholders (`SERVER_URL` / `LICENSE_KEY`); legacy MSI without placeholder → ZIP fallback with `Install-MSI.cmd`.
- Requires revealable product key (`license_key_enc`); audit logs suffix only (no raw key).
- SPA: O programie / Agenci → „Pobierz MSI/ZIP dla klienta”.

### Docs
- Operational manuals (PL): `docs/README.md` index + `INSTALL-GUIDE`, `AGENT-INSTALL`, `ADMIN-GUIDE`, `HOWTO`, `SECURITY-GUIDE`.
- README / PRODUKT / public `/dokumentacja` link the onboarding path (panel install → agent `AR-…` → admin → howto).

## 0.14.2 — 2026-12-07 (Full coverage A–E)

### Wave A — Network maps / lista / duplikaty
- Migracja `00064_network_user_smart_maps` (`network_maps`, `network_map_members`).
- API: `GET /network/tree`, CRUD `/network/maps`, `GET /network/devices/duplicates`, `include=check_summary` → chipy PING/DNS/HTTP/SNMP/RDP/SSH/SMB.
- SPA: `#/siec/mapy`, `#/siec/duplikaty`, dense lista + summary strip.

### Wave B — Profile agentów
- Migracja `00065_agent_profiles` + bindings (agent/branch/AD).
- API CRUD `/agent-profiles` + bind/unbind; SPA `#/platforma/profile-agentow`.

### Wave C — Users smart groups / merge / AD OU
- Migracja `00066_user_smart_groups_merge`.
- API smart groups + `POST /activity/users/merge` + identities; AD tree `?mode=ou` (parent_dn / OU nodes).
- SPA: `#/users/smart-groups`, `#/users/merge`, przełącznik OU w drzewie AD.

### Wave D — Etykiety + protokół
- Prawdziwy QR PNG (`rsc.io/qr`) + Code128 SVG; `GET /assets/{id}/barcode`, `/protocol.pdf`.
- SPA: QR / Code128 / Protokół PDF / Drukuj etykiety.

### Wave E — Regulacje
- Migracja `00067_compliance_notices` (seed RODO/monitoring/NIS2) + ACK + PDF.
- SPA `#/regulacje`.

### Wave UI
- Ribbon Narzędzia: Komunikaty, Duplikaty, Profile, Regulacje; `.svc-chip` + denser tables.

### Docs
- Usunięto porównania konkurencyjne z docs/SPA; audyt pokrycia jako `FEATURE-AUDIT.md`; pełny opis 0.14.x w PRODUKT / FUNKCJE / FEATURE-MATRIX / dokumentacja.html.

## 0.14.1 — 2026-12-07 (License key preview + ribbon fix)

### Fix
- Ribbon: shell reuse no longer nests `.ribbon` inside `.menubar` (staircase cascade).
- CSS: ribbon overflow / nested-ribbon guard.

### Licensing
- Encrypted `license_key_enc` (secretbox) + `POST …/product-license/reveal` for admin key preview.
- Migration `00063_tenant_license_key_enc`. Keys issued before 0.14.1 need one rotate to become revealable.

## 0.14.0 — 2026-12-07 (Product license per client)

### Licensing (product key per tenant)
- One product key (`AR-…`) per tenant with agent seat pool; enroll via `license_key` binds host to client.
- UI `#/o-programie` + Agenci: licencje, instalator (MSI/PS with `LICENSE_KEY`), rotate key (TOTP).
- Legacy one-time `enrollment_token` kept for compatibility.
- Agent/MSI/PS: `LICENSE_KEY` / `LicenseKey` / `license_key` in config.
- Migration `00062_tenant_product_license`.

### UX
- Ribbon Główne / Narzędzia; denser console cards.

## 0.13.4 — 2026-12-07 (Console UI)

### UX
- Desktop-console chrome: menubar, statusbar, flat module tree, classic tabs, dense tables.
- `body.console-mode` hides marketing background FX; Ar-Net cyan accent retained.

## 0.13.3 — 2026-12-07 (HelpDesk + agent tray)

### HelpDesk
- SLA due dates (`respond_due_at` / `resolve_due_at`) on create, mail ingest, IMAP.
- Ticket assignee + category on patch/list; first_response_at on first operator comment.
- Client portal: create/comment own tickets; attachment GET for readers.
- SPA: KPI shadowing fix, priority filter, category/SLA on new ticket.

### Agent Windows
- Broadcast ACK carries interactive `windows_account` (tray → pipe → panel).
- `desktop_notify` balloon title; `hd_message` respects ShowTray; `wake_on_lan` explicit panel-only.
- `build.ps1` publishes `ArNetAgentTray.exe`; tray version 0.12.1.

## 0.13.2 — 2026-12-07 (SPA harden + function verify)

### Fix / UX
- Agent Komendy: per-agent `POST /agents/{id}/activity-collect` (was undefined `runActivityCollect`).
- Unknown hash → `viewNotFound` (no silent Przegląd).
- HelpDesk: ticket status filter works; KPI/kategorie in tabs; reports use KPI + SLA/alerts CSV.
- `scripts/verify-panel-functions.sh` + `route-smoke.mjs` — NAV↔views coverage (51 routes).

### Note
- Kept vanilla SPA (no React rewrite): full console already wired; rewrite would re-port 50+ views without closing parity gaps faster.

## 0.13.1 — 2026-12-07 (Reports / SPA modules / per-tenant)

### Feature
- Report kinds: `alerts_summary`, `helpdesk_sla`, `inventory_snapshot`, `block_violations`, `bandwidth_summary` (+ params from/to/branch); migration `00057`.
- Fixes: network uptime report `observed_at`; productivity trend `active_seconds`/`idle_seconds`.
- SPA module layout: landings `#/network`, `#/inventory`, `#/helpdesk`, `#/alarmowanie`; Dystrybucja MSI; Skrypty hub; denser nav-tree.
- Per-tenant harden: broadcasts, MSI deploy, script run, alert ack, MSI catalog unscoped = globals only; UI `requireContextTenant` gates.

### Docs
- FEATURE-MATRIX / FUNKCJE: reports + console layout + SaaS gates.

## 0.13.0 — 2026-12-07 (Full Out Scope Wave)

### Feature
- **IPFIX v10** + **sFlow v5** UDP collectors (`ARNET_IPFIX_LISTEN`, `ARNET_SFLOW_LISTEN`) → `network_netflow_agg`; NetFlow UI status for all three collectors.
- **MIB SMIv2 importer** (`internal/mibparse`) — upload `.mib`/`.txt` → `oid_tree`; SPA MIB Browser.
- **Mega software_patterns seed** (migration `00054`).
- **PAC + local HTTP proxy + WFP deny-default** (`pac_enabled` / `mitm_enabled` / `web_deny_default`, `00053`) + Users → Blokady toggles.
- **RSoP / local LGPO** (`00052`): `collect_gpresult`, local policy templates, UI `#/users/ad-rsop` — no DC write.
- **`agent-android/`** Kotlin MDM companion (enroll/heartbeat/lock/wipe).
- **Cloud Relay dial-out** (`ARNET_RELAY_ENABLED`): agent→panel WS; remotedesk via relay when NAT/policy.
- **UIA active-tab** enrichment (`00055`, `uia_active_tab_enabled`).
- **Seed 00056:** LGPO templates `arnet-pac-local-proxy`, `arnet-usb-deny-write`, `arnet-doh-off` + sample IF-MIB in `network_mibs`.

### Docs
- FUNKCJE / FEATURE-MATRIX / FEATURE-AUDIT / PRODUKT / website / public `/dokumentacja` / README / SECURITY: stale Out claims → product equivalents + honesty bounds.

## 0.12.6 — 2026-12-07 (license regex + product catalog site)

### Docs / marketing
- `docs/FUNKCJE.md` — module/feature catalog (PL).
- `website/arnet/` — independent ar-net.info offer pages (PDC Chat theme): landing + `moduly.html`.

### Feature
- Licenses: optional `pattern_id` → `software_patterns` (00051); seat count uses publisher/product regex (fallback substring).
- Critical alert beep plays when sound is enabled even without Notification permission.

## 0.12.5 — 2026-12-07 (NetFlow v5 + HelpDesk receipts + AD LDAP)

### Feature
- Built-in NetFlow v5 UDP collector (`ARNET_NETFLOW_LISTEN`, optional `ARNET_NETFLOW_TENANT`); aggregates into `network_netflow_agg` with site CIDR tenant mapping; unit tests for v5 parse.
- HelpDesk: KB detail/edit, chat threads+messages, broadcast enqueue `hd_message` + deliveries/acks (00047) + agent ACK endpoint; SPA counters Dostarczone/Odczytane/Cel.
- AD: real LDAP/LDAPS sync (`internal/adldap` + go-ldap) upsert users/groups/memberships.
- DataGuard: `00049` — `ad_group_id` na `dataguard_acls` i `usb_policies`; `Store.AgentIDsForADGroup` + enqueue `apply_dataguard_acls` zawężony do hostów z sesją członka grupy (best-effort); PATCH `/dataguard/acls/{id}`; SPA wybór grupy AD.
- Mobile MDM light: enrollment tokens + public enroll/heartbeat/ack + lock/wipe/unlock queue (`00050`); SPA Platforma → Mobile; native Android app remains Out.
- AD LDAP: SPA Users → Konektory AD (przycisk Synchronizuj + last_sync/last_error).
- Software patterns seed expand (00048).
- IPFIX/sFlow remain Out (POST ingest / external sidecar).

## 0.12.4 — 2026-12-07 (shell reuse + dense ops tables)

### UX / web
- `shell()` reuse: sidebar/nav stay mounted; tylko `#main` + nav swap przy zmianie trasy.
- Dense tables: Sieć (urządzenia/discovery), Zdarzenia/alerty/system errors.

## 0.12.3 — 2026-12-07 (web console layout)

### UX / web
- Nawigacja MSP: pozycje drugorzędne Network/HelpDesk/Users/DataGuard pod „Więcej…”; poprawne `active` dla podtras.
- Gęstszy layout (sidebar, karty, tabele, banery); ukrywanie zdublowanych tytułów `moduleBanner`+`pageHead`.
- Mobile: drawer Menu zamiast zawijanego paska nawigacji.
- Cache-busting: `index.html` dokleja `?v=<panel>` do `app.js`/`app.css` (immutable 24h).

## 0.12.2 — 2026-12-07 (NetFlow/MIB/port-maps SPA + patterns + alert sound)

### Feature
- NetFlow UI reads `records` + days filter + POST ingest (sidecar/smoke); live router collector remains Out.
- Port mapping UI aligned with API + PUT form; MIB Browser JSON/file import + OID tree viewer.
- Software patterns CRUD (tenant) + seed catalog expansion (`00046`); Assets UI add/delete.
- Browser critical-alert beep + toggles on Powiadomienia (`arnet_alert_notify` / `arnet_alert_sound`).

## 0.12.1 — 2026-12-07 (live_net_bps + SNMPv3 GET + DataGuard ACL push)

### Feature
- Heartbeat `live_net_bps` (sum NIC B/s) + migracja `00045` (`agents.live_net_bps`, `agent_live_metrics.net_bps`) + karta Sieć w Podstawowych.
- SNMPv3 GET na agencie (SharpSnmpLib): `version=3` / `username` lub `snmpv3_cred_id` — panel deszyfruje passphrase i dokleja do `network_check_run`.
- DataGuard: zapis `device-policy` oraz create/delete ACL kolejkuje `apply_dataguard_acls` do aktywnych agentów tenanta; agent egzekwuje Deny_Write Removable/WPD/CD gdy ACL `can_write=false`.

### Agent (Windows) ≥ 0.12.1
- LiveMetrics: NetBps; komenda `apply_dataguard_acls` z `acls[]` / `deny_write_removable`; SNMPv3 via Lextm.SharpSnmpLib.

## 0.12.0 — 2026-12-07 (Wave A–G feature coverage)

### Feature
- **Wave A — Network:** Syslog UDP/TCP collector (RFC 3164/5424, `ARNET_SYSLOG_LISTEN`); SNMP trap UDP receiver (`ARNET_SNMP_TRAP_LISTEN`, BER decode v1/v2c); SNMP v3 credentials CRUD (AES-256-GCM at rest); new check kinds smb/pop3/imap/sql (TCP banner probe); WMI bytes/sec via HB `live_net_bps`; service change detection (snapshot diff, alert `service_state_changed`); MIB Browser UI placeholder (upload); Network Uptime Report UI (host/days selector); Syslog event list UI; migracja 00039.
- **Wave B — Inventory:** Startup items collector (registry Run/RunOnce + Task Scheduler) + API; file_scan command (FileScan.cs; media/archive/exe extensions, max_results, extra_paths) + policy API; uninstall_msi command (UninstallMsi.cs); asset attachments upload/download/delete (multipart; `asset_attachments` tbl); asset QR code SVG (`arnet://asset/{uuid}?tag=…`); offline inventory scanner (PS1 generate + JSON import + UI); inventory change alerts (`inventory_sw_added`, `inventory_hw_changed`); migracja 00040.
- **Wave C — DataGuard:** `dataguard_device_policies` tbl + get/put API; agent `apply_dataguard_acls` command (DeviceClassBlocker.cs; registry SYSTEM\\DeviceInstall\\Restrictions\\DenyDeviceClasses; covers Bluetooth/serial/IrDA/1394/imaging/WPD/CD-DVD); DataGuard device classes UI; policy auto-enqueue on save.
- **Wave D — HelpDesk:** IMAP auto-poller worker (TLS IMAP4rev1 raw; `ARNET_IMAP_POLL_ENABLED`; creates tickets source=email, respects default_category_id/sla); ticket categories CRUD (`hd_ticket_categories`, `hd_category_staff`); ticket file attachments (upload/download, stored under ARNET_UPLOAD_DIR); SLA/KPI dashboard (open, sla_breach, aging, resolved_today, unassigned).
- **Wave E — Users/SmartTime:** AD tree UI (groups by department from `ad_users`); SmartTime productivity trend (30-day per-day score bar chart).
- **Wave F — Alarmowanie:** New alert action types: `write_to_file` (append log, `ARNET_ALERT_LOG_FILE`), `send_snmp_trap` (UDP SNMP v2c trap PDU), `desktop_notify` (agent_notify_queue → agent balloon), `sms` (HTTP webhook POST to gateway_url); browser Notification API for critical alerts (60-second poll, permission request on first critical); migracja 00041.
- **Wave G — Docs:** FEATURE-AUDIT.md (83-row audit, 79 OK / 2 Partial / 2 Out), SCRIPTS.md, FEATURE-MATRIX.md updated, version 0.12.0.

### Schema
- Migracje 00039: `syslog_events`, `snmp_v3_credentials`, `hd_ticket_categories`, `hd_category_staff`, `hd_ticket_attachments`, `inventory_startup_items`, `file_scan_policies`, `agent_service_snapshots`, `dataguard_device_policies`.
- Migracje 00040: `offline_scan_sessions`, `asset_qr_codes`, `alert_action_log`, `agent_notify_queue`; ALTER: `notification_channels.gateway_url`, `hd_mail_inboxes.uid_next/poll_interval_sec/default_*`.
- Migracje 00041: `notification_channels` kind check updated; indexes + agent columns `dataguard_policy_applied_at`, `file_scan_last_at`.

### Agent (Windows) ≥ 0.12.0
- New commands: `file_scan`, `uninstall_msi`, `desktop_notify`, `apply_dataguard_acls`.
- New collectors: `StartupItemsCollector` (Run/RunOnce + schtasks); startup_items in inventory payload.
- TrayHub: `ShowBalloon(title, body)` for desktop_notify.

## 2026-12-07

### Feature
- Biblioteka skryptów (Remote PowerShell / remote cmd): builtins + `script_library` per tenant, komenda `run_script`, UI Computers → Skrypty; migracja 00039; docs/SCRIPTS.md.
- Power actions: Restart / Shutdown hosta + Wake-on-LAN (magic packet); alert corrective `reboot_host`/`shutdown_host`; agent 0.11.1.
- service_control + write_event_log; Assets CSV + seed software_patterns; HelpDesk skrzynki IMAP + mail ingest → ticket; agent 0.11.2 / migracja 00040.
- Pełny audyt pokrycia funkcji (81 pozycji, 6 modułów): docs/FEATURE-AUDIT.md + odświeżona FEATURE-MATRIX.
- Follow-up Partial wiring: HD ticket detail+attachments, DataGuard ACL UI, mobile SPA, file_scan/uninstall_msi API, category staff, network deep nav (traps/port-maps/netflow).
- Nawigacja SaaS: 6 modułów produktu + HelpDesk w jednej pozycji; role admin MSP / operator / admin klienta; pasek kontekstu tenanta.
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
