# Axence nVision — Feature Parity Audit: Ar-Net Control Panel

**Audit date:** 2026-12-07 · **Panel target:** 0.14.2 · **Agent target:** 0.12.1  
**Method:** Code review + API smoke test + UI marker scan + migration analysis.

> **Honesty note:** 0.13.1: Full Out Wave + reports parity (alerts/HD SLA/inventory snapshot…) + SPA module landings (Network/Inventory/HelpDesk/Alarmowanie) + per-tenant gates (broadcast/MSI/skrypty). Still out of marketing scope: DC GPO write, Play listing, kernel MITM/DPI sniffer, full RFC 2578 MIB.

Statuses: **OK** = fully implemented · **Partial** = implemented with known gaps · **Missing** = not yet implemented · **Out** = consciously out of scope

---

## Module 1 — Network (Sieć)

| # | Feature | Axence ref | Status | Notes |
|---|---|---|---|---|
| 1 | Device discovery / CIDR scan | Wykrywanie urządzeń | OK | Discovery + probe agent |
| 2 | Interactive network map | Mapa sieci | OK | Drag-drop, status colors |
| 3 | Sites / locations / MSP branches | Oddziały | OK | network_sites + CIDR |
| 4 | PING / TCP / HTTP checks | Sprawdzenia | OK | Checks + scheduler |
| 5 | SNMP v1/v2c GET + custom OID | SNMP counters | OK | snmp_oid; ifIn/ifOut trends |
| 6 | SNMP v3 (authPriv/authNoPriv) | SNMP v3 | OK | credentials + agent SharpSnmpLib GET ≥ 0.12.1 |
| 7 | WMI counters (CPU/RAM/disk live) | WMI live | OK | Heartbeat live_*_pct + 24h history |
| 8 | WMI network bytes/sec | LAN throughput live | OK | Heartbeat live_net_bps ≥ 0.12.1 + bandwidth_processes |
| 9 | Windows Event Log / Services | Event Log | OK | system-errors + services_snapshot |
| 10 | Service change detection alerts | Zmiany usług | OK | inventory_service_changed alert event |
| 11 | Syslog UDP/TCP collector | Syslog | OK | syslog_events table + UDP/TCP listener |
| 12 | SNMP trap listener | SNMP traps | OK | network_trap_events + UDP listener |
| 13 | Port mapping (switch ports) | Port mapping | OK | network_port_maps CRUD + UI |
| 14 | NetFlow aggregates UI | NetFlow | OK | UI + ingest + NetFlow v5 + **IPFIX v10** + **sFlow v5** UDP collectors |
| 15 | MIB browser (upload + OID tree) | MIB compiler | OK / Partial | JSON + **SMIv2 `.mib` importer**; OID search + ifDescr; full RFC 2578 = out |
| 16 | SMB check | Sprawdzenia SMB | OK | smb check kind in panel probe |
| 17 | POP3 / IMAP check | Sprawdzenia pocztowe | OK | pop3/imap check kinds |
| 18 | SQL check (TCP dial) | Sprawdzenia SQL | OK | sql check kind (TCP banner) |
| 19 | RBAC + audit | Uprawnienia | OK | admin/operator/client + audit chain |
| 20 | Alert rules → email/webhook | Alerty sieci | OK | alert_rules + channels |
| 21 | Network reports (device + site) | Raporty sieci | OK | Uptime 7d + extended rollup |

---

## Module 2 — Inventory (Inwentaryzacja)

| # | Feature | Axence ref | Status | Notes |
|---|---|---|---|---|
| 22 | Software list + Windows Update | Lista SW + WU | OK | inventory SW + WUA |
| 23 | Hardware details (CPU/RAM/disks) | Sprzęt | OK | HW collector |
| 24 | Serial numbers / keys | S/N · klucze | OK | HW S/N + Windows/Office/vendor keys |
| 25 | SMART status + attributes | SMART | OK | FailurePredictStatus + attrs |
| 26 | SMB shares inventory | Udziały SMB | OK | Win32_Share |
| 27 | Local accounts / admins | Konta lokalne | OK | local_users + local_admins |
| 28 | HW/SW change history | Historia zmian | OK | inventory_changes |
| 29 | License seats / patterns | Licencje | OK | seats + software_patterns CRUD |
| 30 | MSI/EXE deploy + catalog | Dystrybucja | OK | deploy_msi + msi_catalog |
| 31 | Startup programs inventory | Autostart | OK | inventory_startup_items (00039) |
| 32 | Task Scheduler inventory | Harmonogram | OK | inventory_startup_items kind=task |
| 33 | File scan (multimedia/zip) | Skan plików | OK | file_scan command + file_scan_results |
| 34 | Uninstall MSI / deploy uninstall | Deinstalacja | OK | uninstall_msi command |
| 35 | EXE disk scan (paths + caps) | Skan EXE | OK | file_scan_policy + scheduled scan |
| 36 | Asset register (ewidencja) | Zasoby IT | OK | assets table CRUD + UI |
| 37 | Asset attachments | Załączniki | OK | asset_attachments + upload/download |
| 38 | Offline inventory scanner | Skaner offline | OK | PowerShell export + import API |
| 39 | Barcode / QR for asset tags | Kody QR | OK | Real QR PNG (`rsc.io/qr`) + Code128 SVG + print sheet + protocol PDF |
| 40 | Mobile device inventory / MDM light | Mobile | OK | API + enroll + lock/wipe + **`agent-android/`** Kotlin companion (Play listing out) |
| 41 | Software pattern base | Baza wzorców | OK | CRUD + seeds 00046/00048 + **mega 00054** |
| 42 | Inventory alerts (sw_added / hw_changed) | Alerty inv. | OK | inventory_sw_added / inventory_hw_changed events |

---

## Module 3 — Users + SmartTime

| # | Feature | Axence ref | Status | Notes |
|---|---|---|---|---|
| 43 | Work time / breaks | Czas pracy | OK | activity_sessions |
| 44 | Application usage | Aplikacje | OK | activity_app_usage |
| 45 | App blocking | Blokowanie app | OK | BlockEnforcer + rules |
| 46 | WWW visits + duration | WWW | OK | DNS + Chromium visits + Firefox |
| 47 | WWW blocking + local page | Blokada WWW | OK | Hosts/NRPT + WFP + local CA |
| 48 | WWW block violations | Naruszenia | OK | block_violations |
| 49 | WWW filter lists (static/dynamic) | Listy filtrów | OK | web_filter_lists + worker |
| 50 | Print + cost | Wydruki | OK | PrintService + cost |
| 51 | Email headers | Nagłówki e-mail | OK | Outlook/Thunderbird |
| 52 | LAN/Internet bandwidth | Łącze | OK | NIC + per-PID |
| 53 | Screenshots | Zrzuty | OK | JPEG periodic |
| 54 | Productivity categories | Produktywność | OK | CRUD + score per user |
| 55 | Daily productivity digest | Digest | OK | productivity_digest |
| 56 | AD LDAP connector sync | Sync AD | OK | `adldap.Fetch` + upsert users/groups/members; SPA konektory AD |
| 57 | AD tree in Users UI | Drzewo AD | OK | `GET /ad/tree` (+ `?mode=ou` parent_dn/OU) + SPA `#/users/ad-tree` |
| 58 | SmartTime productivity charts | Wykresy SmartTime | OK | /activity/productivity-trend endpoint + chart UI |

---

## Module 4 — DataGuard

| # | Feature | Axence ref | Status | Notes |
|---|---|---|---|---|
| 58 | USB device list / connect events | USB | OK | usb_events |
| 59 | File operation audit | Audyt plików | OK | usb_file_events |
| 60 | Audit / block write policies | Polityki | OK | Deny_Write / DeviceInstall AllowDeviceIDs |
| 61 | ACL read/write/execute per user | ACL per user | OK | dataguard_acls enqueue + Deny_Write machine-wide (no per-SID logon) |
| 62 | Per-site / per-AD-group policies | Grupy | OK | branch scope + ad_group binding |
| 63 | Block Bluetooth / COM / serial | Klasy urządzeń | OK | dataguard_device_policy flags |
| 64 | WPD / CD policies | WPD/CD | OK | Deny_Write WPD/CD (0.10.3) |
| 65 | Alerts on USB connect / file | Alerty USB | OK | alert_engine |
| 66 | BitLocker / Firewall view | Bezpieczeństwo | OK | inventory security |

---

## Module 5 — HelpDesk

| # | Feature | Axence ref | Status | Notes |
|---|---|---|---|---|
| 67 | Tickets CRUD + status | Tickety | OK | hd_tickets full CRUD |
| 68 | SLA policies | SLA | OK | hd_sla_policies |
| 69 | Knowledge base | Baza wiedzy | OK | hd_kb_articles |
| 70 | Chat / broadcast | Chat | OK | hd_chat_threads + broadcasts |
| 71 | Ticket categories | Kategorie | OK | hd_ticket_categories (00039) |
| 72 | Ticket file attachments | Załączniki HD | OK | hd_ticket_attachments (00039) + API |
| 73 | IMAP email → ticket auto-create | Poczta→ticket | OK | IMAP poller worker (TLS) |
| 74 | SLA breach / aging KPI widgets | KPI HD | OK | /helpdesk/kpi endpoint + UI |
| 75 | Assign staff to categories | Przypisanie | OK | hd_category_staff table (00039) |

---

## Module 6 — Alarmowanie (Alert Actions)

| # | Feature | Axence ref | Status | Notes |
|---|---|---|---|---|
| 76 | Email / webhook alerts | E-mail / Webhook | OK | notify channels |
| 77 | Restart service corrective | Restart usługi | OK | restart_service action |
| 78 | Run command corrective | Uruchom program | OK | run_command action |
| 79 | Write to file action | Zapis do pliku | OK | write_to_file action + append |
| 80 | Send SNMP trap action | Wyślij trap | OK | send_snmp_trap UDP action |
| 81 | Desktop notify (tray balloon) | Powiadomienie | OK | desktop_notify → hd_message cmd to agent |
| 82 | SMS channel (webhook gateway) | SMS | OK | sms_gateway URL + notify channel |
| 83 | Browser notification sound | Dźwięk alarmu | OK | Notification + Web Audio beep; toggles on Powiadomienia |

---

## Summary

| Status | Count |
|---|---|
| **OK** | ~83 (Full Out Wave product equivalents) |
| **Partial** | MIB depth (SMIv2 subset ≠ full RFC 2578); WWW block (PAC/proxy ≠ kernel MITM) |
| **Missing** | 0 |
| **Out (marketing only)** | DC GPO write; Google Play listing; kernel WFP callout / full TLS MITM; DPI line-rate sniffer |

**Coverage: engineering gaps from prior Out list closed in-repo; marketing “full Axence” items remain honesty-bound.**

---

## Out-of-scope clarifications (not "Missing")

- **Full AD/GPO push to DC** — replaced by **RSoP inventory + local LGPO/registry** apply on the agent host.
- **Cloud Relay** — **implemented** as agent dial-out WebSocket (`ARNET_RELAY_ENABLED`); no separate cloud infra beyond the panel process.
- **NetFlow IPFIX/sFlow** — **implemented** as built-in UDP collectors (v5 / IPFIX v10 / sFlow v5) alongside POST ingest.
- **Full MIB RFC 2578 compiler** — **SMIv2 subset importer** (`.mib` → `oid_tree`) ships; full ASN.1 compiler remains netTools-class.
- **Kernel MITM / `*.*`** — **PAC + local HTTP proxy + WFP deny-default + allowlist** (+ optional TLS intercept for block hosts with panel CA).
- **DPI line-rate** — **UIA active-tab** + process/DNS enrichment instead of a kernel sniffer.
- **Android Play listing** — **`agent-android/`** Kotlin MDM companion is in the monorepo; store hosting is out.
- **Browser alert sound** — Web Notifications API; may require browser permission.

---

*Audit method: source code review + API smoke (migration 00038–00042 tables verified) + SPA marker scan. Does not replace acceptance testing.*
