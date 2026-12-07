# Ar-Net Control Panel — dokumentacja produktu

**Wersja panelu:** ≥ **0.14.14** · **Agent Windows:** ≥ **0.13.4** · **Data:** 2026-12-07  
**Zakres:** Network · Inventory · Users/SmartTime · DataGuard · Alarmowanie · HelpDesk · Licencje produktu · Profile agentów · Regulacje · Nakivo (extra) · Mobile MDM · Cloud Relay  
**Poza zakresem:** GPO write na DC · listing Google Play · kernel MITM/DPI sniffer · pełny RFC 2578 MIB — w monorepo są odpowiedniki produktowe (LGPO, agent-android, PAC/proxy, UIA, SMIv2 importer, IPFIX/sFlow, Relay dial-out).  

**Publicznie (bez logowania):** `/dokumentacja` · `/changelog` (theme Ar-Net / PDC) · PDF przez druk z przeglądarki.  
**Oferta WWW (osobny katalog):** [`website/arnet/`](../website/arnet/) → docelowo [ar-net.info](https://ar-net.info/).

**Indeks dokumentacji:** [README.md](README.md) (ścieżka onboarding od zera).

Powiązane dokumenty:

- [INSTALL-GUIDE.md](INSTALL-GUIDE.md) — instrukcja instalacji panelu  
- [AGENT-INSTALL.md](AGENT-INSTALL.md) — instalacja agenta (`AR-…` / MSI/ZIP)  
- [ADMIN-GUIDE.md](ADMIN-GUIDE.md) — podręcznik administratora  
- [HOWTO.md](HOWTO.md) — scenariusze „jak zrobić X”  
- [SECURITY-GUIDE.md](SECURITY-GUIDE.md) — instrukcja bezpieczeństwa  
- [FUNKCJE.md](FUNKCJE.md) — katalog funkcji (moduły + opisy)  
- [CHANGELOG.md](CHANGELOG.md) — historia zmian (aktualizuj przy każdym wdrożeniu)  
- [FEATURE-MATRIX.md](FEATURE-MATRIX.md) — macierz funkcji i statusów wdrożenia  
- [FEATURE-AUDIT.md](FEATURE-AUDIT.md) — audyt pokrycia funkcji (OK / Partial / Out)  
- [AUDYT-FUNKCJONALNY.md](AUDYT-FUNKCJONALNY.md) — wynik audytu API/UI/agentów  
- [SCRIPTS.md](SCRIPTS.md) — biblioteka skryptów (PS1 offline scanner, power, syslog/SNMP cfg)  
- [ARCHITEKTURA.md](ARCHITEKTURA.md) — ADR i komponenty  
- [ZGODNOSC.md](ZGODNOSC.md) — mapowanie NIS2 / ISO 27001  
- [AGENT-F2.md](AGENT-F2.md) — agent, mTLS, OTA  

---

## 1. Czym jest produkt

Ar-Net Control Panel to konsola MSP utrzymania IT (Network, Inventory, Users/SmartTime, DataGuard, HelpDesk, Alarmowanie):

| Warstwa | Technologia |
|---|---|
| Panel WWW | SPA (vanilla JS), Go API `/api/v1`, TLS przez Caddy |
| Agenci | Windows .NET 8, mTLS na `:9443` (legacy `:8443`), OTA podpisane ECDSA |
| Dane | PostgreSQL 16, migracje goose (**00016–00067**) |
| Extra | Nakivo Director — sync jobów, RPO, restore dual-approve |

Dostęp: allowlist IP (Caddy + panel), logowanie e-mail + hasło + **TOTP obowiązkowe**, RBAC (`admin` / `operator` / `client`).

---

## 2. Moduły i funkcje

### 2.1 Przegląd (AdminCenter)

KPI agentów, sieć, logowania 4625, Backup RPO, widgety KB / USB / licencje / sieć / OTA / Activity. Skróty do wszystkich modułów.

### 2.2 Network

| Funkcja | Jak użyć |
|---|---|
| Lokalizacje / CIDR | `#/siec` → lokalizacje |
| Discovery | probe lokalizacji / discovery hosts |
| Mapa lokalizacji | drag-drop status urządzeń |
| Mapy user / smart | `#/siec/mapy` · `network_maps` |
| Duplikaty / check chips | `#/siec/duplikaty` · `include=check_summary` |
| Checki | ICMP, TCP, HTTP, SNMP, **SNMP OID** (community + OID) |
| Alerty down/latency | lista + ACK |

**Network deep:** NetFlow v5 + IPFIX v10 + sFlow v5 UDP; MIB Browser JSON + importer SMIv2 `.mib` (nie pełny RFC 2578).

### 2.3 Inventory · Computers

Trasa: `#/computers/{id}/…` (alias `#/agenci/{id}/…`).

Zakładki: Podstawowe · Sprzęt · Oprogramowanie · Usługi/SMART · **Logi Error** · Historia · Aktualizacje · Users · Administratorzy · Certyfikaty · Komendy · Skrypty · Remote.

| Funkcja | Uwagi |
|---|---|
| HW/SW inventory | Odśwież inv. (agent ≥ 0.6.5 / pełne 0.10.x) |
| Windows Product ID / klucz | Agent ≥ **0.10.3** (OEM / DigitalProductId / partial WMI) |
| BitLocker / Firewall / USB | zakładka Sprzęt |
| WU skan / instalacja | per host + bulk w `#/aktualizacje` |
| MSI deploy | komendy / MSI packages · `#/inventory/dystrybucja` |
| Assets / etykiety | QR PNG, Code128, protokół PDF |
| Remote HTML5 | soft-KVM + Cloud Relay dial-out |

### 2.4 Users / SmartTime

Trasa: `#/users/…` — konta Windows + Activity.

| Zakładka | Funkcja | Agent |
|---|---|---|
| Czas pracy | sesje active/idle | ≥ 0.9.0 |
| Aplikacje | active/running/elevated | ≥ 0.9.0 |
| WWW | domeny DNS + displaydns PL/EN | ≥ 0.10.2 |
| Wydruki | + koszt `print_cost_per_page` | ≥ 0.10.1 |
| Łącze | LAN vs Internet (RFC1918) | ≥ **0.10.3** |
| Screenshoty | JPEG wg polityki | ≥ 0.10.0 |
| E-mail | nagłówki Outlook / .eml / Thunderbird | ≥ 0.10.29 |
| Blokady | app kill + WWW (hosts/NRPT/HTML :80/:443, static+dynamic, WFP ALE exact/suffix) | ≥ 0.10.29 |
| Naruszenia | rejestr prób WWW/app | ≥ 0.10.22 |
| Produktywność | kategorie + score **per użytkownik Windows** + digest dzienny | ≥ 0.10.1 |
| Smart groups / merge | grupy logiczne + scalanie tożsamości | panel 0.14.2 |
| Polityka | flagi Activity + branch override; listy **per klient (tenant)** | ≥ 0.10.0 |

**OK:** WWW = DNS + Chromium/Firefox + UIA active-tab; PAC + lokalny proxy + WFP deny-default; łącze NIC+TcpTable; live metrics; RSoP/LGPO local; Cloud Relay dial-out.  
**Poza zakresem:** sniffer DPI L7; kernel TLS MITM bez CA; zapis GPO na DC.

### 2.5 DataGuard

| Funkcja | Opis |
|---|---|
| USB connect | zdarzenia podłączeń |
| File-audit | operacje USB + udziały sieciowe |
| Polityka audit/block | heartbeat `usb_policy`; block bez listy = Deny_Write; block + allow_list = DeviceInstall AllowDeviceIDs (≥ 0.10.4) |
| Udziały SMB | `Win32_Share` w inventory → Sprzęt (≥ 0.10.4) |
| BitLocker / Firewall | widok w inventory |

**ACL:** machine-wide Deny_Write + klasy urządzeń (`apply_dataguard_acls`); bez per-logon SID.

### 2.6 Alarmowanie

| Funkcja | Trasa / API |
|---|---|
| Security Event Log | `#/zdarzenia` — 4624/4625/4740/4672/4720/4732/1102 |
| System/Application Error | `#/zdarzenia` + `#/computers/{id}/logi` · API `/system-errors` |
| Alerty panelu | ACK / Close |
| SMTP / webhook / Teams / Slack | `#/powiadomienia` + Ustawienia→Akcje — SMTP serwera, kanały, test-send, reguły, quiet hours |
| Reguły event→akcja | m.in. `backup_rpo`, `patch_critical`, `network_down`, `productivity_daily` |
| Raporty CSV/PDF | `#/raporty` + harmonogramy cron |

### 2.7 Aktualizacje / OTA / Licencje

- Brakujące KB, skan/instalacja bulk, plany w oknie serwisowym, harmonogramy.
- OTA agentów: podpisane paczki, rollouty canary.
- Licencje seats vs installed + wzorce nazw.
- **Licencja produktu per klient (0.14.x):** klucz `AR-…`, pula agentów, enroll `LICENSE_KEY`, reveal (TOTP), UI `#/o-programie`.
- **Profile agentów:** `#/platforma/profile-agentow` (bindings agent/branch/AD).
- **Regulacje:** `#/regulacje` — notices RODO/monitoring/NIS2 + ACK + PDF.

### 2.8 HelpDesk

Tickety per tenant, SLA/KPI, KB, chat, komunikaty z ACK, skrzynki IMAP → ticket (`#/helpdesk`).

### 2.9 Nakivo (extra Ar-Net)

| Krok | Opis |
|---|---|
| Director | `#/nakivo/director` — URL, konto, TLS pin, sync |
| Joby / RPO | dryf vs `rpo_minutes`, alerty `backup_rpo` |
| Przywracanie | `#/przywracanie` — job → recovery points → cel → okno → uzasadnienie → **2× admin** → `JobManagement.run` (wymaga `recovery_job_id` w target — job RECOVERY_*/FLASH_BOOT) |

Klient Director: JSON-RPC `POST /c/router` (nie REST `/c/v1`). Scheduler co 1 min: `RunRestorePlans`.

### 2.10 Administracja MSP

Klienci/oddziały · użytkownicy panelu · audyt (łańcuch hashy) · IP allowlist · system info · `#/o-programie` · ribbon Główne/Narzędzia.

---

## 3. Wymagania agenta

| Wersja | Zakres |
|---|---|
| 0.8.x | DataGuard USB, BitLocker/Firewall |
| 0.9.0 | Activity MVP |
| 0.10.0 | Blokady, screenshoty, e-mail, file-audit, SNMP OID |
| 0.10.1 | Digest, koszt druku, shares, AgentProtect |
| 0.10.2 | DNS WWW PL + displaydns |
| **0.10.3** | LAN/Internet, Windows key, DataGuard WPD/CD, AgentProtect auto+failureflag |
| **0.10.4** | DataGuard allow_list (DeviceInstall), udziały SMB, koszt wydruku w UI |
| **0.10.5** | AgentProtect ACL; Office partial keys; SMART FailurePredict |
| **0.10.6** | WWW Chromium History (title/URL) |
| **0.10.7** | Live CPU/RAM/disk w heartbeat; DataGuard UI per oddział/mapa |
| **0.10.8** | TCP bandwidth share; windows_accounts self-scope; sparkline 24h |

**AgentProtect (≥ 0.10.5):** `start=auto` + recovery + service SDDL (IU bez stop/delete) + `icacls` RX Users. Admin/SYSTEM nadal może odinstalować.

---

## 4. Bezpieczeństwo (skrót)

1. Allowlist IP fail-closed (Caddy + panel).  
2. TOTP przy logowaniu i przy akcjach krytycznych.  
3. Audyt append-only z weryfikacją łańcucha.  
4. Agent: mTLS, podpis komend ECDSA P-256, OTA z podpisem paczki.  
5. Sekrety (Nakivo, SMTP) — AES-GCM, write-only w API.  

Szczegóły: [ZGODNOSC.md](ZGODNOSC.md), [ARCHITEKTURA.md](ARCHITEKTURA.md).

---

## 5. Szybki start operatorski

1. Zaloguj się (hasło + TOTP) — [INSTALL-GUIDE.md](INSTALL-GUIDE.md).  
2. `#/klienci` → klient; `#/o-programie` → klucz `AR-…`; MSI/ZIP z `LICENSE_KEY` — [AGENT-INSTALL.md](AGENT-INSTALL.md).  
3. `#/siec` — lokalizacja + CIDR + checki / mapy.  
4. `#/users/polityka` — włącz Activity; poczekaj na heartbeat.  
5. `#/powiadomienia` — SMTP + reguły.  
6. `#/nakivo/director` — (opcjonalnie) sync i RPO.  
7. `#/aktualizacje/ota` — utrzymuj agentów ≥ **0.12.1**.  

Scenariusze: [HOWTO.md](HOWTO.md) · podręcznik: [ADMIN-GUIDE.md](ADMIN-GUIDE.md).  
Okno serwisowe WU/restore: zwykle **20:00–02:00** Europe/Warsaw (walidowane w backendzie).

---

## 6. Protokół weryfikacji (audyt funkcjonalny)

Wykonano na hoście produkcyjnym `192.168.2.9` (2026-12-05):

| Obszar | Wynik |
|---|---|
| Health server/db/caddy | healthy |
| API GET wszystkich kluczowych endpointów SPA | **200** (43+ ścieżek) |
| `/system-errors` (+ filtr agent) | **200**, dane z Event Log |
| UI markers (restore, DataGuard, SNMP OID, 0.10.3, …) | obecne |
| Trasy SPA (przegląd…licencje) | komplet |
| Release OTA `0.10.3` | published |
| Dane: security_events / system_errors / activity | obecne |

**Uwagi operacyjne z audytu:**

- Nakivo: brak skonfigurowanych jobów do czasu zapisu Directora (`backup_jobs=0`).  
- SMTP: kanały trzeba dodać w UI (pusta lista ≠ brak funkcji).  
- USB events mogą być 0, dopóki nie podłączono nośników.  
- Część historycznych `self_update`/`collect_inventory`/`remote_desktop` ma status failed — nie blokuje bieżącego API.  
- OTA 0.10.3: **STRAŻ i MAPY** — `agent_version=0.10.3`, status active.  
- Fałszywy alarm parsera audytu: `GET /system-errors?agent_id=…` zwraca 200 (body `items/since/total`); skrypt czasem oznacza `?` zamiast kodu.

Kryteria „działa”: endpoint 200 + UI ma widok + agent w wymaganej wersji (gdzie dotyczy). Pozycje Out (GPO DC / Play / kernel MITM / DPI sniffer / pełny RFC 2578) nie są testowane jako pełny zakres produktu.

Pełny protokół: [AUDYT-FUNKCJONALNY.md](AUDYT-FUNKCJONALNY.md).

---

## 7. Kontakt / utrzymanie

 / Ar-Net · `biuro@ar-net.info`  
Panel: `arnetctl backup` · aktualizacje obrazu serwera + OTA agentów.
