# Ar-Net Control Panel — luki pokrycia względem nVision (analiza)

**Data:** 2026-12-07 · **Panel:** ≥ 0.14.3 · **Agent:** ≥ 0.12.1  
**Metoda:** FEATURE-MATRIX / FUNKCJE / FEATURE-AUDIT / PRODUKT / CHANGELOG + routes SPA/API/agent + publiczna macierz i changelog nVision (manual.axence.net, axence.net list-of-changes, HelpDesk/DataGuard docs).  
**Cel:** co jeszcze wdrożyć, żeby **zwiększyć pokrycie** — nie powtarzać fal już domkniętych (0.12–0.14.x).

> W UI produktu **nie** używać brandu referencyjnego. Ten plik jest dokumentem analitycznym — wolno nazwać nVision jako punkt odniesienia.

---

## 1. Werdykt

Ar-Net ma **szerokie pokrycie checklisty modułowej** nVision (Network · Inventory · Users · SmartTime · DataGuard · HelpDesk · Alarmowanie): większość pozycji z publicznej tabeli „Functionality of modules” jest **OK** albo świadomie **Out** z produktowym odpowiednikiem (PAC/proxy zamiast kernel MITM, LGPO zamiast GPO DC, UIA zamiast DPI, SMIv2 zamiast pełnego MIB, Relay dial-out, `agent-android/`).

**FEATURE-AUDIT (Missing: 0)** dotyczy **własnej** zadeklarowanej macierzy — nie oznacza „parytetu głębokości z nVision 17/18”. Realne luki to głównie:

1. **Głębia HelpDesk / Remote** (consent OK, view_only OK; brak blokady I/O, multi-monitor UI, file transfer, IM do agenta, whistleblower, custom fields, approval paths, ticket↔asset).  
2. **Inventory / Assets CMDB** (brak relacji assetów, typów z atrybutami, bulk duplicate, WinGet, preview multimediów/ZIP).  
3. **Raporty** (~20 kinds vs ~130 + wizard custom).  
4. **DataGuard** (allow_list HW ID OK; brak encrypted-org USB whitelist / temporary unblock / exclude printers / per-SID logon).  
5. **Android inventory barcode + audyty porównawcze** (jest MDM light, nie skaner majątku).  
6. **Network polish** (packet loss stats, custom tools na mapie, WMI file push jako osobny kanał).

**Już nie proponować ponownie (wdrożone 0.12–0.14.x):** licencja AR-…, mapy user/smart, profile agentów, smart groups/merge, compliance/Regulacje, productivity per-user + account picker, installer MSI/ZIP per client, docs operatorskie, RD cursor 0.12.4 / soft-KVM, tray + ACK, report account select, usunięcie Axence z UI, IPFIX/sFlow, Cloud Relay dial-out, PAC/deny-default, RSoP/LGPO, UIA, mega patterns, SNMP v3 GET, itd.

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
| Check summary chips / duplikaty / user+smart maps | OK | — | — | 0.14.2 |
| Packet loss / packet stats (PING…) | partial | S | P2 | Jest latency/ok; brak osobnej metryki lost% w results UI |
| SNMP środowiskowe (toner/temp/wilgotność) | partial | S–M | P2 | Custom OID + MIB subset; brak gotowych profili drukarek/UPS |
| Port mapping + traffic | OK / partial | M | P2 | CRUD OK; korelacja port↔host deep partial |
| File distribution via WMI | partial | M | P3 | Jest `deploy_msi` / scripts; nie klasyczny WMI copy |
| MIB full RFC 2578 compiler | Out | — | — | SMIv2 importer OK |
| Custom tools w menu mapy | missing | S | P3 | Brak registry narzędzi kontekstowych |
| Raport Atlas / mapa / grupa urządzeń | partial | M | P1 | Uptime + kinds; brak scope „mapa/Atlas” jak w Reports 17+ |

### 3.2 Inventory

| Feature | Status | Effort | Pri | Uwagi |
|---|---|---|---|---|
| HW/SW/WU/SMART/shares/startup/tasks/keys/seats/patterns/MSI | OK | — | — | |
| Assets CRUD + CSV + załączniki + QR/Code128/protokół | OK | — | — | 0.14.2 |
| Typy assetów + własne atrybuty (schema) | partial | M | P1 | `category` string; brak typów/pól custom |
| Relacje asset↔asset / user / license (NIS2) | missing | M | P0 | Brak tabeli relacji + UI + raporty |
| Bulk create / duplicate assets | missing | S | P1 | nVision 17 |
| Ticket ↔ asset linking | missing | M | P0 | Wymaga HD + Inventory |
| File scan media/zip | partial | M | P2 | Lista path/size; **brak** title/author/zawartość ZIP + preview |
| EXE + registry entries inventory | partial | M | P2 | file_scan EXE + scripts; brak pełnego katalogu exe/registry jak nVision |
| Offline scanner | OK | — | — | PS1 |
| Android barcode inventory + porównanie audytów | missing | L | P1 | `agent-android/` = MDM lock/wipe, nie skaner majątku |
| WinGet remote software updates | OK | — | — | Wave 4: `winget_upgrade` (agent ≥ 0.12.7) |
| Defer deploy gdy host offline → po online | partial | M | P1 | Kolejka komend TTL; brak UX „po włączeniu” + retry policy |

### 3.3 Users / SmartTime

| Feature | Status | Effort | Pri | Uwagi |
|---|---|---|---|---|
| Czas / app / WWW / blokady / druk / e-mail / łącze / screenshoty / score / digest / trend / AD / smart groups | OK | — | — | 0.14.x |
| WWW block depth | partial / Out | — | — | PAC+proxy+CA; kernel MITM = Out |
| Static desktop view (bez kontroli) | OK | — | — | `view_only` |
| Self-service „moja aktywność” end-user | partial | M | P2 | Rola `client` + accounts; brak lekkiego portalu pracownika |
| Login audit report (Users) | partial | S | P2 | Security events 4624/25 istnieją; brak dedykowanego report kind |

### 3.4 DataGuard

| Feature | Status | Effort | Pri | Uwagi |
|---|---|---|---|---|
| USB events / file-audit / Deny_Write / AllowDeviceIDs / device classes / AD group bind | OK / partial | — | — | Machine-wide |
| ACL R/W/X per user (logon SID) | partial | L | P2 | ACL enqueue + Deny_Write; **bez** per-SID przy logowaniu |
| Encrypted org USB allow / private block | partial | L | P1 | allow_list HW ID; brak BitLocker To Go / cert-based trust |
| Temporary unblock nośników | missing | M | P1 | nVision 17.5 |
| Exclude printers from audit | missing | S | P3 | |
| Central policy Atlas → mapa → AD → host | partial | M | P2 | Tenant/branch/AD group; brak pełnej hierarchii Atlas |

### 3.5 HelpDesk / Remote

| Feature | Status | Effort | Pri | Uwagi |
|---|---|---|---|---|
| Tickety / SLA / KPI / KB / chat panel / IMAP / categories / attachments / broadcasts ACK | OK | — | — | |
| RD consent | OK | — | — | `require_consent` |
| RD block mouse/keyboard u użytkownika | OK | — | — | Wave 3: `block_input` + `remote_control` / Windows BlockInput (agent ≥ 0.12.6) |
| Multi-monitor / wybór ekranu / multi-admin session | OK | — | — | Wave 4: monitor_index + multi_admin + screen mask |
| Screen mask podczas supportu | missing | M | P2 | |
| Two-way file transfer w sesji RD | OK | — | — | Wave 3: `/remote/{id}/files` + agent `fetch_file`/`push_file` |
| Process manager / registry edit z HD | partial | M | P2 | Scripts katalog; brak UI HD „procesy/registry” |
| Instant messenger agent↔operator (tray) | OK | — | — | Wave 3: `hd_im` + `/agents/{id}/im` + agent `/helpdesk/im` reply |
| Whistleblower (anonimowa strona + polityka) | missing | M | P0 | nVision 17; PL compliance |
| Custom ticket fields / approval paths / substitutions | missing | L | P1 | |
| PowerShell library w HD (multi-host + historia) | OK | — | — | Wave 3: `agent_ids` batch + `/scripts/runs` + multi-select w `#/scripts` |
| Ticket screenshots (paste image) | partial | S | P2 | Załączniki OK; brak paste-to-body |
| Business cards użytkowników (tel/email/przełożony) | missing | S | P3 | AD attrs partial |

### 3.6 Raporty / Alarmowanie / Platforma

| Feature | Status | Effort | Pri | Uwagi |
|---|---|---|---|---|
| ~20 report kinds + schedules CSV/PDF | OK / partial | — | — | vs ~130 + wizard |
| Custom report wizard / spaces / favorites / history | partial | — | — | Wave 4: favorites + history (bez pełnego wizard/spaces) |
| Time-window / after-hours alert conditions | partial | S | P1 | Schedules WU/restore; alert rules bez quiet hours |
| Agent protect / OTA / Mobile MDM light / Relay | OK | — | — | Play listing = Out |
| netTools-class utilities | Out | — | — | |

---

## 4. Top 15 next (kolejność rekomendowana)

| # | Item | Status dziś | Effort | Pri | Dlaczego |
|---|---|---|---|---|---|
| 1 | **Ticket ↔ asset linking** (+ „My assets” w portalu client) | missing | M | P0 | Synergia HD+Inventory (nVision 17); kontekst supportu |
| 2 | **Asset relations** (asset–asset/user/license) + raport | missing | M | P0 | NIS2 / risk; nVision 17–18 |
| 3 | **Whistleblower** — publiczna strona zgłoszeń + szablon polityki | missing | M | P0 | Compliance PL/EU; nVision 17 |
| 4 | **Custom asset types + atrybuty** | OK | — | — | Wave 3: `asset_types` + attributes + SPA |
| 5 | **Bulk duplicate assets** | missing | S | P1 | Szybki win z 17.0 |
| 6 | **RD: BlockInput lokalny** (opcjonalna blokada myszy/klawiatury użytkownika) | OK | — | — | Wave 3 done |
| 7 | **RD: file transfer** dwukierunkowy w sesji | OK | — | — | Wave 3 done |
| 8 | **Tray IM** (dwukierunkowy chat operator↔użytkownik) | OK | — | — | Wave 3 done |
| 9 | **Temporary USB unblock** (+ audit TTL) | OK | — | — | Wave 3: `usb_temp_unblocks` |
| 10 | **Defer / retry deploy** po online + UX | OK | — | — | Wave 3: `deploy_deferred` + heartbeat promote |
| 11 | **Report pack expansion** (mapa/Atlas scope, login audit, asset ops) — bez pełnego wizard | partial | M | P1 | Mostek do 130 reports |
| 12 | **Alert quiet hours / time window** | partial | S | P1 | nVision 17 alarm settings |
| 13 | **HD PowerShell library UX** (multi-host + historia z `#/scripts`) | OK | — | — | Wave 3 done |
| 14 | **File scan metadata + ZIP listing + preview** | partial | M | P2 | Głębia Inventory |
| 15 | **Android inventory barcode** (audyt vs panel + diff) | missing | L | P1 | Osobna aplikacja od MDM |

**Runner-upy (P2–P3):** multi-monitor RD UI, screen mask, encrypted USB trust, WinGet updates, custom report wizard, packet-loss stats, map custom tools, self-service activity portal, approval paths / custom ticket fields.

---

## 5. Fale wdrożeń 2–4

*(Fala 1 = już dostarczone 0.12–0.14.x — nie powtarzać.)*

### Fala 2 — Compliance + CMDB + HD context (≈ 4–6 tyg., P0–P1)

1. Asset relations + typy/atrybuty + bulk duplicate. → **partial 2026-12-07**: relations CRUD + duplicate + report; typy/atrybuty schema = later.  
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
| Głębia UX / CMDB / HD 17–18 | **~55–70%** — tu Top 15 |
| Świadome Out | Udokumentowane; nie liczyć jako dług |

Po Falach 2–3 oczekiwane przesunięcie głębokości w stronę **~80%+** na ścieżkach MSP (ticket context, assets NIS2, whistleblower, RD/IM, DataGuard temp).

---

## 8. Mapy / Agenty / Dystrybucja (analiza vs UI nVision)

Porównanie z zrzutami ekranu (mapa urządzeń · mapa „Podłączone agenty” · okno „Zadania dystrybucji”). W produkcie Ar-Net **bez** brandu referencyjnego.

### 8.1 Mapa urządzeń (grupy Firewall / NAS / Switch / Printer)

| Element nVision | Ar-Net przed luką | Gap | Pri |
|---|---|---|---|
| Węzeł: ikona + **latency ms** + badge protokołu (SNMP) | Mapa lokalizacji: kropka + `hostname \|\| ip`; chips tylko w tabeli urządzeń | Latency + svc-chips na węźle mapy | P1 |
| Etykieta: **hostname/DNS** nad IP (IP jako secondary) | Często samo IP / `gateway` gdy brak PTR | Preferencja hostname/DNS (agent → device → IP) | P0 |
| Smart boxy po typie urządzenia | Brak grupowania wizualnego po `device_type` | Grupy smart map (Firewall/NAS/Switch/Printer/…) | P1 |
| Toolbar edycji mapy | Drag + siatka + zapis układu lokalizacji | OK (partial vs bogaty toolbar) | P3 |

### 8.2 Mapa „Podłączone agenty” (grupy Windows 10 / 11)

| Element nVision | Ar-Net przed luką | Gap | Pri |
|---|---|---|---|
| Osobna smart mapa agentów online | Discovery „agenci vs hosty” + `#/agenci`; mapy user/smart tylko `device_id` | Węzły agentów na smart map + filtr `source=agents` | P0 |
| Grupowanie po OS (Win10 / Win11) | `agents.os_version` w API, brak UI mapy | `group_by=os` na mapie agentów | P0 |
| Hostname + IP + latency na chipie | Lista agentów: hostname/OS/IP; bez latency na mapie | Spójny chip jak na mapie sieci | P1 |

### 8.3 Zadania dystrybucji (MSI/EXE)

| Element nVision | Ar-Net przed luką | Gap | Pri |
|---|---|---|---|
| Lista zadań z postępem % i stanem | `#/inventory/dystrybucja`: paczki + bulk `deploy_msi`; brak listy zadań | Agregacja komend `deploy_msi` (batch) + UI postępu | P0 |
| Grupy „W trakcie” / „Ukończone” | Status per command w DB (`queued`…`succeeded`) | Widok zadań z progress barem | P0 |
| OTA canary/staged | `#/aktualizacje/ota` + `agent-rollouts` | Osobny tor (nie mieszać z MSI) | — |

### 8.4 Status wdrożenia (ta fala Network polish)

| Item | Status |
|---|---|
| FEATURE-GAP sekcja 8 | done |
| `display_name` + hostname preference na mapie/liście | done (ta fala) |
| svc-chips + latency na węzłach mapy lokalizacji | done (ta fala) |
| Smart map detail: agenci + grupowanie OS / device_type | done (ta fala) |
| UI „Zadania dystrybucji” + API batch `deploy_msi` | done (ta fala) |
| Packet-loss % / custom tools na mapie | nadal partial / missing (P2–P3) |

---

## Powiązane

- [FEATURE-MATRIX.md](FEATURE-MATRIX.md) — status wdrożenia  
- [FEATURE-AUDIT.md](FEATURE-AUDIT.md) — audyt własnej macierzy  
- [FUNKCJE.md](FUNKCJE.md) · [PRODUKT.md](PRODUKT.md) · [CHANGELOG.md](CHANGELOG.md)
