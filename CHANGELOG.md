# Changelog — Ar-Net Control Panel

## 0.15.71 / Agent 0.13.31 — WWW visits from browser only (2026-12-09)

- Root cause of “sites the user never opened”: DNS Event Log is machine-wide (prefetch, OS, other processes) and was still counted as visits once an interactive account was known.
- Agent: WWW visits only from Chromium/Firefox history + UIA active tab; DNS used solely for block/TCP observation.
- Skip blocked hosts in browser-history and UIA visit paths; require Windows account on history rows.

## 0.15.70 / Agent 0.13.30 — Activity account attribution (2026-12-09)

- Root cause of `(nieznane)` apps/WWW: DNS Event Log is machine-wide and blocked sinkhole lookups were counted as “visited sites” with empty account; WTS only read the console session (RDP users missed).
- Agent: `BestInteractiveUser` (console + Active/Connected/Disconnected RDP); skip DNS WWW without a user; never count blocked hosts as visits; apps require a logged-on account; Chromium history every 5 min.
- Panel: refuse empty-account app/website rows on upload.
- Noise: vmtools / NVDisplay excluded from apps.

## Agent 0.13.29 — SNMP varbind value parse (2026-12-09)

- SNMP GET parser no longer returns request-id `1` / community; reads the value after the OID in the varbind (real toner levels / sysDescr).

## 0.15.69 / Agent 0.13.28 — Printer toner SNMP values (2026-12-09)

- Root cause: OID profile `params.kind` (gauge/string) overwrote check `kind=snmp_oid` in probe payload → agent ran ICMP and stored `avg 0ms · loss 0%` as toner “values”.
- Panel `checkToTarget` keeps check kind; maps profile kind to `value_kind`.
- Agent: treat gauge/string as snmp_oid when OID present; parse SNMP value after community (no more `public` as sysDescr/toner).
- UI: ignore ping/community junk in toner cards.

## 0.15.68 — Activity banner: actionable shortcuts (2026-12-09)

- Removed the repeated plain-text „Co dalej” tip from every Activity tab.
- Podsumowanie only: quick links to Produktywność, Trend, Raporty.

## Agent 0.13.27 — Block violations: Windows account + URL (2026-12-09)

- TCP/IP / proxy / block-page violations no longer upload with empty `account` → panel showed `(nieznane)`.
- Record path uses Activity console-user hint, then WTS active session; website rows get `https://host/` when path is unknown (ALE block has no HTTP URL).

## 0.15.67 — Activity summary per user (2026-12-09)

- Podsumowanie: chips + tabela „Per użytkownik” na górze; przycisk „Pokaż” filtruje cały widok po koncie Windows.
- Lista kont w filtrze obejmuje też `(nieznane)` (puste konto z DNS bez sesji interaktywnej).
- Filtr `?account=(nieznane)` dopasowuje puste kolumny `account` w Activity.

## Agent 0.13.26 — NRPT full wipe on corrupt DnsPolicyConfig (2026-12-09)

- Event 1023 / 0x57: ClearNrpt only removed keys with `ArNet-Block-*` DisplayName; orphan/corrupt GUID keys (empty name) stayed and kept DNS failing.
- Clear/verify now removes **all** `DnsPolicyConfig` children before reinstalling sinkhole rules (UG hosts: Ar-Net-owned NRPT only).

## Agent 0.13.25 — Registry hive selection + license fallback (2026-12-09)

- Do **not** prefer `HKLM\SOFTWARE\ArNet\ScanServer` merely because `ServerUrl` exists there (dual-write repair scripts broke endpoint enroll by hiding `LicenseKey` under Agent).
- Prefer ScanServer only when installed under `…\ScanServer` or `AgentRole=scan_server`; fall back LicenseKey/Pin/Url across both hives.
- Clearer missing-license log (hive/role/data); retry enroll every 2 minutes instead of 15.
- `Fix-ArNetAgentPanelRetarget.ps1`: Agent hive only, preserve LicenseKey, clear stale ScanServer keys on endpoint hosts.

## 0.15.66 — Fix re-enroll 500 (revoke_reason NOT NULL) (2026-12-09)

- Re-enroll reuse path set `revoke_reason=NULL`, which violates `agents.revoke_reason NOT NULL` and returned HTTP 500 (`SQLSTATE 23502`).
- Clear with empty string on reactivation so MAPY/STRAŻ (and any MSI reinstall) can enroll again.

## Agent 0.13.24 — Harden NRPT WWW sinkhole (2026-12-09)

- Root cause of MAPY DNS Event 1023 (0x57): `BlockDnsSinkhole` wrote 3 NRPT rules per `*.suffix` via `Add-DnsClientNrptRule` (UTF-8 BOM scripts, silent failures); after OTA re-enroll the DnsPolicyConfig table had 12 unreadable keys.
- Fix: registry-based clear/install (ConfigOptions=8, Version=2), one leading-dot rule per suffix (apex/www stay in hosts), UTF-8 no BOM, Global mutex, verify-or-wipe if `Get-DnsClientNrptRule` fails.
- STRAŻ SCM 7031 during OTA 0.13.22: service recovered and re-enrolled; no Application/.NET crash payload in telemetry — treat as OTA restart churn (failure actions), not a separate runtime bug.

## 0.15.65 / Agent 0.13.23 — Nakivo sync via LAN Scan Server (2026-12-09)

- Panel no longer dials Nakivo Director over the internet (fixes `network is unreachable` to private `192.168.x.x:4443`).
- Sync enqueues signed `nakivo_sync` to the tenant Scan Server / probe agent; agent HTTPS-login to Director (read-only), returns jobs; panel imports statuses as before.
- UI: clear LAN-via-scanner note, probe/scan agent picker, Synchronizuj queues to scanner.
- Migration `00103_nakivo_lan_sync`: `nakivo_connections.probe_agent_id` + command type.

## 0.15.64 — Readable map + Axence-like device icons (2026-12-09)

- Map: default radial/cluster around gateway for denser sites, Mini nodes (icon + short name), ± zoom, thinner sparse links, taller canvas; no badge clutter on map nodes.
- Device icons (map + list + detail): Win7/8/10/11, Windows Server (+2012–2025), router, switch, NAS, printer, firewall, AP, camera, UPS, Linux, host/PC.
- Classification: OS from agent/inventory, `device_type` + SNMP sysDescr + services; router separated from firewall; AP/camera/NAS/UPS heuristics extended.

## 0.15.63 — Hide superseded agents after OTA re-enroll (2026-12-09)

- Re-enroll with the same `machine_guid` **reuses** the existing agent row (keeps id/branch/history) instead of leaving a revoked stub + new row.
- `GET /agents` soft-hides revoked stubs that have a live twin (same tenant + `machine_guid` or hostname); `?include_superseded=1` shows them (Agenci filter „Odwołane”).
- Agenci / Computers UI no longer lists superseded duplicates by default.

## 0.15.62 / Agent 0.13.22 — SNMP packs: printers/toners + switch ports (2026-12-09)

- Global **Pakiet SNMP**: auto-classifies printers/switches/firewalls/UPS and seeds Printer-MIB toners (CMYK slots) or IF-MIB overview; idempotent `POST /network/snmp-packs/ensure`.
- Device SNMP tab: toner level cards + ifOperStatus on port table; UI button on Urządzenia.
- Agent `snmp_poll_interfaces`: ifOperStatus + ifHC* 64-bit counters (fallback ifTable), up to 128 ports.
- Auto `device_type` from sysDescr; toner-low network alerts when supply level ≤15%.

## 0.15.61 / Agent 0.13.21 — Devices AGENT chip, readable map, hostname scan (2026-12-09)

- Devices list: **AGENT** chip in Usługi (yes/no); removed separate Agent column; hostname shown with IP under Nazwa.
- Map: taller canvas, adaptive grid spacing, auto-relayout when saved nodes overlap, hide service chip clutter (AGENT + latency only), **Rozłóż** instead of Zagęść.
- Scan Server / agent probe: reverse-DNS (`Dns.GetHostEntry`) on successful checks; panel stores resolved hostname (never overwrites with bare IP).

## 0.15.60 / Agent 0.13.20 — OTA distinguishes agent vs Scan Server (2026-12-09)

- Separate OTA ZIP: `ArNetScanServer-*-win-x64.zip` (lean, signed) vs endpoint `ArNetAgent-*-win-x64.zip`.
- Panel queues `self_update` with the matching package from `modules_status.role`; download/`update-check` select by role or `?name=`.
- Agent `ApplyUpdate` installs to `Program Files\ArNet\ScanServer` for skaner (no tray), `…\Agent` for endpoint.

## Agent 0.13.19 — Update order: tray → service → replace (2026-12-09)

- OTA `ApplyUpdate` and `deploy_msi` stop **tray first** (schtasks End/Disable + kill + wait), then the Windows service, then binary replace; re-enable/run tray after start.
- MSI: `util:CloseApplication` for `ArNetAgentTray.exe` before service stop / file replace.

## 0.15.59 — Re-enroll keeps Oddział (branch) (2026-12-09)

- On agent re-enrollment (MSI reinstall / same `machine_guid` or hostname), inherit `branch_id` from the superseded or previous row so Oddział stays assigned after update.

## Agent 0.13.18 — Resumable OTA package download (2026-12-08)

- `DownloadToFileAsync`: HTTP Range resume, up to 12 retries with backoff, 3‑minute idle-stall abort+resume, no 60s `HttpClient` cutoff on large transfers (separate download client with infinite timeout).
- Fixes incomplete ~150 MB ZIP downloads over WAN (UG MAPY/STRAŻ) that left `self_update` stuck and agents offline.

## Agent 0.13.17 — Pin = Caddy local ROOT SPKI only (2026-12-08)

- Root cause of pin churn: Caddy `tls internal` leaf on `:9443` rotates ~every 12h (new key → new SPKI). Packages briefly pinned the leaf; agents broke after rotation.
- **Policy:** `ARNET_AGENT_SERVER_PIN` / `install-defaults.pin` = SPKI of `caddy-local-root.crt` (stable root, currently `7a953e…`). Never auto-probe live leaf; never overwrite `.env` pin from leaf.
- `build-linux.sh` documents this and can derive pin from the CA file when env is empty.

## Agent 0.13.16 — Packages rebuilt with live panel SPKI pin (2026-12-08)

- Rebuild ZIP/MSI/ScanServer on MDR with then-current `:9443` **leaf** SPKI (superseded by 0.13.17 root policy).
- Includes 0.13.15 Event Log source fix for `ArNetScanServer`.

## Agent 0.13.15 — Scan Server Event Log source (2026-12-08)

- Create `ArNetScanServer` Application event source on start (fallback `ArNetAgent`) so the worker does not die on first log before enroll.

## 0.15.58 — Scan Server MSI enrolls into panel (2026-12-08)

- Agent **0.13.14**: Windows Service host binds to `ArNetScanServer` when installed under `Program Files\ArNet\ScanServer` (was hard-coded `ArNetAgent` → SCM start failed, no enroll, host missing from Agenci).
- Agenci list shows badge **Skaner** for `modules_status.role=scan_server`; hides remote desktop actions for that role.

## 0.15.57 — Nav icons + Scan Server package (2026-12-08)

- Left nav / ribbon / module hubs use SVG icons (Axence-like).
- **Scan Server** role (`agent_role=scan_server`): discovery/SNMP probe on Windows Server in the client LAN; no Activity/WWW/USB/tray.
- Per-client download: `/api/v1/clients/{id}/scan-server-installer.msi` + Agenci UI **Scan** button.
- Base package discovery: `ArNetScanServer-*-x64.msi` / `latest.scan.msi`; WiX `Package-ScanServer.wxs` + build scripts.

## 0.15.56 — WWW filter lists: allow before block (2026-12-08)

- Per-client WWW filter list API/UI sorts **allow** rules above **block** (then static before dynamic).
- Agent expansion already preferred allow; display order now matches enforcement.

## 0.15.53 — Per-client agent installers on Agenci (2026-12-08)

- `#/agenci` lists **all** tenants with labeled MSI/ZIP downloads and install instructions (Atlas only highlights the row).
- Product-license table exposes direct MSI/ZIP links per client.

## Agent 0.13.14 — Scan Server SCM service name (2026-12-08)

- `AddWindowsService` / recovery / apply-update use `ArNetScanServer` when the binary runs from the Scan Server install tree so the MSI service can start and enroll.

## Agent 0.13.13 — Scan Server role (2026-12-08)

- `AgentRole=scan_server` via `HKLM\SOFTWARE\ArNet\ScanServer` / env; skips tray, Activity, USB, WWW relay.
- MSI `ArNetScanServer-…-x64.msi` installs service `ArNetScanServer` under `Program Files\ArNet\ScanServer`.

## Agent 0.13.12 — Correct SPKI pin for panel.ar-net.info (2026-12-08)

- Package pin is the live **SPKI** SHA-256 of `:9443` (not the X.509 cert fingerprint).
- Default host remains `https://panel.ar-net.info:9443`.

## Agent 0.13.11 — OTA retarget to panel.ar-net.info (2026-12-08)

- `ApplyUpdate` applies `install-defaults.url` / `.pin` into registry, `config.json`, and `state.json` so agents migrate off the old panel host.
- Default package host is now `https://panel.ar-net.info:9443` (override with `ARNET_PANEL_URL` / `ARNET_SERVER_PIN`).

## 0.15.52 — App usage groups + system-noise filter (2026-12-08)

- Reports/UI hide Windows noise (`dwm`, `csrss`, `LogonUI`, …); add kind **`app_usage_by_group`** (Document editing / Web Browsing / E-mail…).
- Activity summary top-apps + `app_usage` / `app_usage_top` / productivity skip system processes; seed favorite in Activity space.
- Agent **0.13.10**: expanded `IsNoise` and never attributes active time to noise CPU leaders.

## 0.15.51 — Default report spaces + favorite templates (2026-12-08)

- `POST /reports/ensure-defaults` seeds 5 spaces (Activity/Sieć/Security/Inventory/HD) and ~25 core favorites with last-30-days PDF params.
- Raporty hub auto-fills empty spaces/ulubione; button „Wstaw podstawowe szablony”.

## 0.15.50 — Professional HTML alert/report e-mails (2026-12-08)

- Default alert/report mail: intro + gray metadata box (Tytuł/Opis/Ważność/Host/metryki) + footer — Axence-like layout.
- Multipart HTML+plain; custom `email_body_html` on rules still overrides.

## 0.15.49 — Map Sprzęt CPU/RAM from real inventory (2026-12-08)

- Workspace **Sprzęt** rollup reads `cpu_model` / `hardware.cpu.name` and RAM from `memory_modules` (fallback `memory_mb`).
- Disk GB sums all fixed volumes; Bezpieczeństwo shows AV; report `hardware_summary` aligned.

## 0.15.48 — Fix Pliki download/upload (writable store + 256 MiB) (2026-12-08)

- Host file transfers write to `ARNET_UPLOAD_DIR` (`./data/uploads`) — `downloads` stays `:ro`.
- Caddy `request_body` raised to **256MB** (panel + agent) so Pobierz / Wgraj work beyond 2–10 MB.
- Fix Windows path basename on Linux (`C:\TEMP\file` → `file`); mark failed `file_get` transfers.
- SPA: **Wgraj z mojego komputera…** + size guard; agent **0.13.9** raises file limit to 256 MiB.

## 0.15.47 — Faster Pliki command path (agent 0.13.8) (2026-12-08)

- Heartbeat idle **2s** / pending **1s** (was 5/3); agent processes commands before inventory/USB.
- Agent **0.13.8**: burst re-pull after pending so folder refresh is ~1–3 s instead of ~30 s.

## 0.15.46 — Fast Pliki wait + local↔host copy (2026-12-08)

- `files/list` and `files/get` wait server-side for agent result (no SPA 30s timeout).
- **Wyślij z PC…** → `POST /agents/{id}/files/put` (local→host) · agent **0.13.7** `file_put`.
- Faster command poll fallback; cancel stale interactive commands; mig `00100_agent_file_put`.

## 0.15.45 — Fix Pliki explorer poll (GET /agents/{id}/commands) (2026-12-08)

- Add `GET /agents/{id}/commands` with full `result.details` so host **Pliki** explorer (and process poll) can read `file_list` / `file_get` outcomes instead of timing out.

## 0.15.44 — Agent 0.13.6 OTA (file explorer + AV inventory) (2026-12-08)

- Publish **ArNetAgent 0.13.6** as panel latest (`ArNetAgent-latest-win-x64.zip` + `agent_releases`).
- Agent: `file_list` / `file_get` host explorer, `security.antivirus` (SecurityCenter2); tray/helper aligned to 0.13.6.

## 0.15.43 — Fix duplicate goose migration 97 (2026-12-08)

- Rename host-files migration to `00099_agent_host_files` (was colliding with HD KB/workflows `00097`).
- Restores healthy server/worker boot after 0.15.42 image crash-loop.

## 0.15.42 — Host card: Pliki explorer + Logowania + Bezpieczeństwo (2026-12-08)

- **Pliki** na karcie hosta: explorer dysków/katalogów (`file_list`) + **Pobierz** bez sesji RD (`file_get`, max 64 MiB) · agent ≥ **0.13.6**.
- Zakładki **Logowania** (sesje + Security 4624/4625) i **Bezpieczeństwo** (BitLocker / AV / Firewall / USB).
- Usługi Windows: Start / Stop / Restart (`service_control`) z UI.
- Inventory: `security.antivirus` (SecurityCenter2). Migracja `00099_agent_host_files`.

## 0.15.41 — Application recognition (unclassified + inventory suggest) (2026-12-08)

- **Rozpoznawanie aplikacji** (`#/users/rozpoznawanie`): top nierozpoznanych app/WWW + one-click reguły SmartTime.
- API: `GET /activity/unclassified-apps`, `GET /activity/unclassified-websites`, `GET /assets/software-patterns/suggest`.
- Produktywność / Aplikacje: skrót „Bez kategorii” z szybkim `+ reguła`.
- Assets: **Sugeruj z inventory** — produkty bez pokrycia wzorcem → tenant pattern.

## 0.15.40 — Atlas Users/Assets depth + shell event drawer + MIB ★ (2026-12-08)

- Atlas **Użytkownicy**: wyszukiwanie, grupowanie po domenie, obecność z `/host-users` (zalogowany / host / admin).
- Atlas **Zasoby**: wyszukiwanie + grupowanie po lokalizacji.
- Statusbar **Alarmy** → trwała, zwijana szuflada zdarzeń w shell (host + sieć), nie tylko modal.
- MIB browser: ulubione MIB/OID (localStorage ★), filtr „tylko ulubione”, pasek szybkiego skoku do OID.

## 0.15.39 — Atlas modes + smart defaults + add-device depth (2026-12-08)

- Sieć atlas roots: **Urządzenia · Użytkownicy · Zasoby** (`#/siec?atlas=`).
- **Utwórz brakujące** smart mapy: `POST /network/maps/ensure-smart-defaults` (connected/missing/ważne/BitLocker).
- Dodaj urządzenie: typ, ważność, flagi Server/Router.
- Statusbar event drawer: live alerts host + sieć.

## 0.15.38 — Map workspace tabs + atlas Oddziały (2026-12-08)

- Smart/user maps: Mapa · Lista · Agenty · Sprzęt · Historia · Bezpieczeństwo (`#/siec/mapy/{id}/…`) via `GET /network/maps/{id}/workspace`.
- Atlas tree groups sites under Oddziały (branch folders).

## 0.15.37 — Fix site „Wykryj serwisy” 502 timeout (2026-12-08)

- Site detect-services was sequential and could run >90s → Caddy EOF/502.
- Faster short dials, 8-way parallel scan, overall 55s budget with partial results; SPA default limit 20 + clearer timeout message.

## 0.15.36 — Device counters + statusbar depth (2026-12-08)

- **Utwórz licznik** wizard: `GET /network/counter-presets`, `POST /network/devices/{id}/counters` — IF-MIB traffic/errors/operStatus, HOST-RESOURCES CPU/storage, sysUpTime, custom OID → `snmp_oid` checks with optional warn/crit.
- Device **ważność** (`importance`: critical/important/normal/low) on PATCH + properties edit; smart map preset „Ważne”.
- Statusbar: device up/warn/down, service check OK/FAIL, open alarms; click alarms → event drawer from overview recent alerts.

## 0.15.35 — Client org admin = operator powers (2026-12-08)

- Role `client` ranks as operator for API/SPA (`can("operator")`, `requireRole(operator)`), still tenant-scoped — not MSP admin.
- Updates hub: scan/install all, plans, schedules, OTA unlocked for admin klienta; HelpDesk/Alarmowanie nav parity inside org.

## 0.15.34 — Fix Sieć crash (`tree is not defined`) (2026-12-08)

- Network site view used undefined `tree` after rename to `netTree` — broke `#/siec` for all roles including client admins.

## 0.15.33 — TOTP label: Ar-Net Panel + account (2026-12-08)

- otpauth URI keeps literal `Issuer:Account` so Google Authenticator shows **Ar-Net Panel** and the login e-mail.

## 0.15.32 — Readable TOTP QR code (2026-12-08)

- MFA QR PNG now uses `rsc.io/qr` `PNG()` scaler (was tiny in corner via broken `Image()`).
- Larger on-screen QR (≈288px) with proper padding; asset label QR PNG fixed the same way.

## 0.15.31 — Site workspace tabs (2026-12-08)

- Site selection workspace: Mapa · Lista · Agenty · Sprzęt · Historia · Bezpieczeństwo (`#/siec/{id}/…`).
- `GET /network/sites/{id}/workspace` — agents in CIDR/linked devices, hardware rollup, 7-day check history, BitLocker/Firewall + alerts.

## 0.15.30 — Smart maps BitLocker + app versions (2026-12-08)

- Smart map sources: `bitlocker_off` / `bitlocker_on` / `bitlocker` from inventory `security.bitlocker`.
- Smart map `software` / `app_version` with `app_match` — agents grouped by installed version.
- Maps hub presets/buttons: BitLocker off/on, Aplikacja… (e.g. 7-Zip / ESET).

## 0.15.29 — Admin password reset for users/clients (2026-12-08)

- `PATCH /users/{id}` with `reset_password: true` issues a one-time password, forces change on next login, kills sessions.
- New OTP is e-mailed via server SMTP (same path as account invite); SPA shows **Reset hasła** on Users for all accounts except self.

## 0.15.28 — Client account invite e-mail (2026-12-08)

- Creating a client portal login (`POST /clients/users`) or any user (`POST /users`) sends login + one-time password via server SMTP to that address.
- Response includes `email_sent` / `email_error`; SPA shows whether mail was delivered (OTP still shown as admin backup).
- Audit `user.invite_email` on send success/failure.

## 0.15.27 — Atlas badges + smart maps agents/missing (2026-12-08)

- Atlas health badges (up / warn / down) on sites list and maps hub tree.
- Smart map presets: Connected agents (online, group by OS) and Missing agent (devices without agent).
- Sites/tree API expose `down_count` / `warn_count` for badge counts.

## 0.15.26 — Readable top ribbon menu (2026-12-08)

- Larger ribbon tab/link type, higher contrast labels, wrapped action groups.
- Shorter Main toolbar captions; clearer hover/active states.

## 0.15.25 — Network service detection (2026-12-08)

- Detect TCP services from Options → Monitorowanie → `tcp_services` (SSH/HTTP/HTTPS/SMB/RDP/SNMP/print/DNS…).
- API: `POST /network/devices/{id}/detect-services`, `POST /network/sites/{id}/detect-services` — probe + seed `network_checks` with `last_ok` for map chips.
- SPA: „Wykryj serwisy” on device list, device properties, check modal, and site row; print chip on map.

## 0.15.24 — Users properties + full Activity coverage (2026-12-08)

- User properties hub `#/users/uzytkownik/{account}`: KPI, day grid, top apps/WWW, hosts, AD card, violations.
- Presence board `#/users/obecnosc` (logged-on now).
- Account filter on prints / bandwidth / screenshots / email / violations; cross-links from Konta, Podsumowanie, AD cards, smart groups.
- Smart groups Edit (PUT); screenshot lightbox; ROUTE_META for all Users tabs.

## 0.15.23 — Network map icons + device properties (2026-12-08)

- Typed map icons (Firewall / NAS / Switch / Printer / Windows / Server) with SNMP/OS/offline badges.
- Hostname/DNS primary labels; click/double-click map node → `#/siec/urzadzenie/{id}` properties.
- Device properties: performance gauges (linked agent), basic info edit, NIC/SNMP interfaces, status history, remote access.
- API: `GET/PATCH /network/devices/{id}`.

## 0.15.22 — HelpDesk CSAT + SLA auto-escalation (2026-12-08)

- Ticket CSAT (1–5) after resolve/close; KPI avg + count; system event on rate.
- Auto-escalation on respond/resolve SLA breach (priority bump, notify `hd_sla_escalation`); manual Escalate on ticket.
- Migration `00098_hd_csat_escalation`.

## 0.15.21 — Main ribbon parity + Options depth (2026-12-08)

- Ribbon Główne/Narzędzia/Informacje with action groups matching console Main toolbar; global search (Ctrl+G).
- Options: Skaner plików tab (`/inventory/file-scan-policy`); Agent/tray modes (always / alarms / minimized) + minimize-to-tray.

## 0.15.20 — CMDB relation graph (2026-12-08)

- Visual CMDB relation graph (`GET /assets/relation-graph`, SPA `#/assets/graf`) with neighborhood root/depth and type filters.
- Left nav: always-expanded polish — Sygnalista only under HelpDesk; ROUTE_META coverage for secondary links.

## 0.15.19 — Left nav always fully expanded (2026-12-08)

- Remove „Więcej / Mniej” collapse from the module sidebar; tree + secondary links always visible.

## 0.15.18 — KB categories/ratings + approval workflow templates (2026-12-08)

- Knowledge base categories (filter in SPA + `/baza-wiedzy`) and helpful yes/no ratings (public).
- Named multi-step approval workflow templates; apply chain on a ticket from detail.
- Seed global KB categories + sample two-step workflow (migration 00097).

## 0.15.17 — Software distribution depth (2026-12-08)

- Distribution tasks: named batches, host picker, EXE/MSI args presets, defer offline in bulk.
- Retry failed / cancel queued for MSI batches; deferred panel with cancel in `#/inventory/dystrybucja`.
- WinGet fleet bulk shares `batch_id`/`task_name` and appears in distribution task list.
- `deploy_deferred.task_name` (migration 00096); promote on online preserves task name.

## 0.15.16 — Depth residual: SLA BH · ticket scripts · WinGet fleet · DataGuard edit (2026-12-08)

- HelpDesk SLA due dates use business-hours minutes (`AddWorkingMinutes`, Europe/Warsaw); create/PATCH accept `business_hours`; SPA editor.
- Run PowerShell/library script from ticket detail (`ticket_id` + system event on ticket).
- WinGet fleet hub `#/inventory/winget` + `GET /inventory/winget-upgrades` + bulk upgrade.
- DataGuard: PATCH USB policy (mode/certs/allow-list); ACL edit in SPA; temp unblock from USB event row (`agent_id` in events API).

## 0.15.15 — HelpDesk KB sample articles (2026-12-08)

- Add 16 published global KB articles (ticket FAQ, printers, network, USB, remote, SLA, whistleblower vs HD).
- Aimed at reducing end-user tickets; visible on `/baza-wiedzy`.

## 0.15.14 — Fix public portal CSP (inline scripts) (2026-12-08)

- Move `/sygnalista` and `/baza-wiedzy` logic to external JS (`sygnalista.js`, `baza-wiedzy.js`).
- Fixes policy stuck on „Ładowanie…” under `script-src 'self'` CSP.

## 0.15.13 — Public KB / sygnalista theme + publish seed (2026-12-08)

- `/baza-wiedzy` and `/sygnalista` use docs-public Ar-Net dark theme (nav like dokumentacja/WWW).
- Seed 4 published global KB articles; refresh default whistleblower policy body.
- Seed-defaults copies KB; SPA notes how to publish KB + sygnalista policy.
- Public policy prefers non-empty body; empty portal shows operator instructions.

## 0.15.12 — Multi-step HD approvals (2026-12-08)

- Approval chain: `step_order`, ordered list, decide blocked until earlier steps close.
- Ticket host shortcuts: Procesy / Rejestr (plus existing IM/Pulpit/Skrypty).
- Unit tests for approval step helpers.

## 0.15.11 — HelpDesk residual + USER-GUIDE (2026-12-08)

- IMAP inbox **PATCH** (host/login/secret/enabled/poll/defaults) + SPA Edytuj.
- Ticket **watchers** (list/add/remove); approvals **approver_user_id**.
- Substitutions **DELETE**; KB `?q=` search + public portal `/baza-wiedzy`.
- Ticket GET `time_spent_total_min`; agent_id validated against ticket tenant.
- Docs: `USER-GUIDE.md`, HOWTO/FEATURE-GAP bump; unit tests HD helpers/seed.

## 0.15.10 — HelpDesk default templates (2026-12-08)

- Seed global HD defaults: 10 categories, 4 SLA policies, 10 custom fields (migration `00091`).
- Lists include global (`tenant_id IS NULL`) templates; copy onto empty tenants.
- SPA: „Wzorce domyślne” → `POST /helpdesk/seed-defaults` (force fills missing names).

## 0.15.9 — HelpDesk operator depth (2026-12-08)

- Tickets: host (`agent_id`), SLA due badges, time log (`time_spent_min`), typed custom fields.
- Ticket actions: IM tray / Pulpit / Skrypty when host linked; substitutions auto-assign.
- New SPA: `#/helpdesk/pola`, `#/helpdesk/zastepstwa`; chat reply for clients; tray IM history on host.
- HelpDesk hub links Sygnalista; FEATURE-GAP module coverage marked honestly (API OK ≠ SPA depth).

## 0.15.8 — Login reports account filter + map/CMDB polish (2026-12-08)

- `security_summary` and `login_audit` honor Windows account filter (picker + client self-scope).
- Network map toolbar: align H/V, center, compact (plus grid + save).
- CMDB: define type attributes in SPA; asset detail shows/edits schema values (`type_id` + `attributes` on GET).

## 0.15.7 — Scripts run without Atlas pick (2026-12-08)

- `/scripts/run` inherits tenant from target agent(s) when Atlas context is empty.
- Host Scripts tab adopts agent tenant; single-client MSP auto-selects Atlas.
- Save-to-library uses host/Atlas tenant with a clear prompt if still missing.

## 0.15.6 — Never-lock all panel accounts (2026-12-08)

- All known panel users (admin / operator / client / readonly) are never account-locked and skip login/MFA rate limits.
- IP rate limit remains only for unknown e-mails (anti-enumeration noise).

## 0.15.5 — Admin never-lock (2026-12-08)

- MSP `admin` accounts are never account-locked and are exempt from login/MFA rate limits (break-glass).
- Superseded for all roles by 0.15.6.

## 0.15.4 — Nakivo read-only monitoring (2026-12-07)

- Nakivo restored as **extra** product: UI shows recent backup jobs/status from Director API only.
- No job/settings changes from the panel; restore planner deferred („później”).
- Admin: API connection + sync (read import) only.

## 0.15.3 — Password guard + product surface cleanup (2026-12-07)

- DB trigger blocks raw `UPDATE users.password_hash` unless `arnet.allow_password_change=on` (migration `00090`).
- `admin reset-password` requires `--force`; install update asserts hashes unchanged.
- Root cause of post-deploy login breakage: CLI/smoke resets — not install/entrypoint.
- Login-activity report SQL aligned to `security_events` columns (no `e.details`).
- **Nakivo (extra):** read-only monitoring of recent backups via Director API — no job/settings changes; restore testing later.

## 0.15.2 — Android inventory scanner companion (2026-12-07)

- Public `POST /api/v1/mobile/public/inventory/scan` for enrolled devices.
- `agent-android` **0.2.0**: Inventory tab + camera barcode (ML Kit) → asset match.
- FEATURE-GAP: cert USB trust stop-list corrected (already Wave 9/11); Android scanner no longer deferred.

## 0.15.1 — Atlas-inherited alert scope + agent 0.13.5 (2026-12-07)

- Alert rules: `network_map_id` / `site_id` / `device_id` + `inherit_children` (migration `00089`); engine matches map members / site / host.
- Agent **0.13.5** OTA: per-SID device-class ACL apply on logon (`DeviceClassBlocker`).

## 0.15.0 — Package 3 UX + deferred backlog (2026-12-07)

### SmartTime / UX
- KPI hero, stacked `prodBar`, `dayGrid`, „Co dalej” on Activity summary / productivity / work-time and module landings.
- Reports hub grouped: Activity · Sieć · Security/DataGuard · Inventory · HelpDesk/Ops; productivity trend legend.

### Reports
- Report pack to **~130** kinds (migration `00087`); wizard categories updated.

### Alarmowanie / SMTP
- Alert delay / repeat / on_end (`alert_rule_fire_state`, migration `00088`).
- HTML email body + subject templates (`{{host}}`, `{{rule}}`, `{{message}}`, …).
- MS OAuth2 SMTP (`auth_mode=oauth2`, XOAUTH2) on `server_smtp_settings`.
- Host-unavailable email (`agent_offline` / `check_down` / `network_down`) opt-in only (`00086`).

### DataGuard
- Per-principal device-class ACL (`dataguard_device_policy_principals`) + logon-scoped agent apply (HKU DenyDeviceClasses).

### Out (unchanged)
- Kernel MITM / full MIB RFC compiler / netTools product remain Out.

## 0.12.4 — merge Wave H into main (2026-12-07)

Wave H API/SPA items landed on main alongside Full Out / reports / console UI. Residual DB: `00058_snmp_v3_check_bind.sql`.

## 0.12.1 — Wave H parity (2026-12-07)

### Network
- SNMPv3 GET checks: `snmp_v3` kind; bind `snmp_v3_cred_id` to network checks; credentials decrypted in command payload to agent (migration 00045 live_net_bps; SNMPv3 bind in 00058).
- Check kinds extended: `smb`, `pop3`, `imap`, `sql` (UI + server validator).
- SPA check create form: `snmp_v3_cred_id` field visible for `snmp_v3` kind.

### Agent heartbeat
- `live_net_bps` (NIC aggregate bytes/sec) accepted in heartbeat, persisted in `agents`, returned in `/agents/{id}/live-metrics` (migration 00045 live_net_bps; SNMPv3 bind in 00058).

### DataGuard
- DataGuard ACL section in `viewDataGuard` SPA: list / create / delete ACL entries.
- ACL create/delete dispatches `apply_dataguard_acls` command to affected active agents.
- USB policy create also enqueues `apply_dataguard_acls` to tenant/branch agents.

### Inventory
- Dedicated `POST /agents/{id}/file-scan` and `POST /agents/{id}/uninstall-msi` endpoints — enqueue signed commands; replaces workaround script fallback.
- SPA autostart tab shows "Skan plików" and "Deinstalacja MSI" buttons.

### HelpDesk
- Ticket detail view `#/helpdesk/tickety/{id}` — comments history, attachment upload/download.
- HD Category staff API: `GET/POST /helpdesk/categories/{id}/staff`, `DELETE .../staff/{userID}`.
- SPA `viewHDCategories` shows assigned staff; "Przypisz" / "Usuń" staff buttons.

### Mobile
- SPA `#/mobile` view listing registered mobile devices (`viewMobileDevices`).
- Nav link "Urządzenia mobilne" added under Inventory sidebar group.

## 0.10.1 — Feature wave (no HelpDesk) (2026-12-05)

### Users / SmartTime
- Activity collectors: work time, apps, WWW (DNS), prints, bandwidth (`00016`).
- Blocks (app kill + hosts), productivity categories, screenshots, e-mail headers (`00018`).
- Daily productivity digest + print cost estimate (`00019`); branch Activity policy overlay.

### DataGuard
- USB connect audit/block; file-audit on removable **and** network shares.
- BitLocker / Firewall remain in inventory.

### Network
- Service checks: ICMP, TCP, HTTP, SNMP, **snmp_oid** (custom OID GET).

### Agent
- Windows agent **0.10.1**: Activity + DataGuard file auditor + AgentProtect (service recovery).
- Docs: `docs/FEATURE-MATRIX.md` (macierz funkcji).

### Still out of scope
- HelpDesk module; full AD/GPO; MIB compiler; SNMP traps/syslog; NetFlow; assets/barcode/Android.

## 0.5.0 — Roadmap foundation (2026-12-04)

### Security / agent commands
- ECDSA P-256 **command signing** (`cmdsign`): private key Docker secret `command_sign.key`; public key in enroll/heartbeat as `server_sign_pubkey`.
- Agents ≥ 0.5.0 verify command envelopes (canonical `id|type|agent_id|issued_at|expires_at|nonce|sha256(payload)`), reject missing/invalid signatures and nonce replay.
- Signed command types: `self_update`, `wu_scan`, `wu_install`, `collect_events`, `network_probe` (plus legacy `collect_inventory`).

### OTA rollouts
- `agent_rollouts` / `agent_rollout_results`: canary → staged → full, fail-threshold pause, rollback to previous published package (n-1).
- SelfUpdater keeps `ArNetAgent.exe.prev` and rolls back when the Windows service fails to stay running after upgrade.
- Publisher ZIP.sig verification retained from 0.4.3.

### Network monitoring
- Sites, devices, checks, alerts, map layout; panel UI „Sieć”.
- Agent `network_probe`: ICMP, TCP ports, lightweight SNMPv2c sysDescr against signed target list.

### Windows Update
- Agent executors for `wu_scan` / `wu_install` (WUA COM on Windows).
- `POST /updates/plans/{id}/dispatch` queues signed commands; `update_schedules` for recurring plans.

### Nakivo + notifications + reports
- `nakivo.HTTPClient` with TLS fingerprint pinning; `POST /settings/nakivo/sync` pulls jobs into `backup_jobs`.
- SMTP + HTTPS webhook helpers (`notify`); CSV/PDF report builder (`reports`) via `POST /reports`.

### Client portal (tenants / oddziały)
- Migration `00006`: `branches`, `users.tenant_id` / `branch_id`, `agents.branch_id`, `network_sites.branch_id`, role `client`.
- Admin UI **Ustawienia → Klienci i oddziały**: create client, branch, client login; assign agent to branch.
- Client logins: MFA + password change like MSP staff; read-only views scoped to own tenant (optional single branch).

### Remote desktop
- Browser view/control: `POST /agents/{id}/remote/start` + live JPEG frames + input events.
- Agent command `remote_desktop` (0.5.1+): screen capture over mTLS, mouse/keyboard injection.
- UI: Agenci → **Pulpit** / **Podgląd**.

### Auth UX
- TOTP only at login; step-up TOTP for panel actions removed (session + RBAC + CSRF remain).

### Still out of scope
- Deep hardware/software inventory product features.

## 0.4.2 — Zdalna aktualizacja agenta (self_update) (2026-11-18)

### Serwer
- `POST /api/v1/agents/{id}/update` (admin + TOTP) → kolejka komendy `self_update` z SHA-256 najnowszej paczki.
- Agent API: `GET /agent/v1/package`, `GET /agent/v1/package/download` (mTLS); `update-check` zwraca meta gdy jest nowsza wersja.
- Migracja `00004_self_update.sql` (typ komendy `self_update`).

### Agent Windows 0.4.2
- Obsługa `self_update` + helper `--apply-update` (stop usługi → kopia exe → start).

## 0.4.1 — Agent F3 telemetry (2026-11-18)

### Agent Windows
- Kolektor Security Event Log (4624/4625/4740/4672/4720/4732/1102) + System/Application Error/Critical, bookmark w `telemetry-cursors.json`, pierwsze uruchomienie: ostatnie 48 h.
- Skan WUA (pending KB) → `POST /agent/v1/telemetry` (panel: zdarzenia bezpieczeństwa + `missing_kb`).
- `modules_status.telemetry=ok`; wersja agenta **0.4.1**.

## 0.2.0 — F2: agent Windows + mTLS (2026-11-03)

### Serwer (Go)
- **API agentów `/agent/v1/*`**: enroll, heartbeat, inventory, commands, telemetry, renew, update-check.
- **PKI** agent CA ECDSA P-256; revoke by fingerprint on every request.

## 0.1.0 — F1: fundament (2026-11-03)
- Docker Compose (PostgreSQL 16 + Go + SPA + Caddy), auth + TOTP, RBAC, CSRF, allowlist 2-warstwowa, audyt hash-chain, kopie, pełny UI.
