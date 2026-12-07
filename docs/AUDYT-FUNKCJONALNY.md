# Audyt funkcjonalny Ar-Net Control Panel

**Data:** 2026-12-05 · **Host:** 192.168.2.9 · **Panel:** 0.5.0 · **Cel agenta:** 0.10.3

Metoda: sesja MFA-verified (inject), wywołania wszystkich kluczowych `GET /api/v1/*` używanych przez SPA przez Caddy + `X-Forwarded-For` z allowlisty; weryfikacja markerów w `app.js`; stan DB (agenci, komendy, telemetria).

---

## Werdykt

**Produkt funkcjonalny w zadeklarowanym zakresie (bez HelpDesk).**  
Wszystkie kluczowe endpointy API odpowiedziały **HTTP 200**. UI zawiera komplet tras i markerów funkcji (restore, DataGuard, SNMP OID, system-errors, 0.10.3).

---

## 1. Infrastruktura

| Komponent | Stan |
|---|---|
| `arnet-server` | Up, healthy |
| PostgreSQL | Up, healthy |
| Caddy | Up (443/80/9443/8443) |
| Healthcheck `/arnet-server healthcheck` | OK |

---

## 2. Macierz API (skrót)

Wszystkie poniższe → **200**:

`me`, `dashboard/overview`, `agents`, `clients`, `host-users`,  
`security-events`, `system-errors`, `alerts`,  
`network/sites|devices|alerts|discovery`,  
`activity/summary|work-time|apps|websites|prints|bandwidth|screenshots|emails|blocks|productivity|policy?tenant_id=…`,  
`dataguard/policies|usb-events|file-events`,  
`backups/jobs`, `restore/plans`, `settings/nakivo`,  
`patches`, `updates/plans|schedules`, `agent-updates`, `agent-rollouts`,  
`licenses`, `msi-packages`, `agent-packages`,  
`reports/schedules`, `notifications/channels`, `alert-rules`,  
`system/info`, `settings/ip-allowlist`, `audit`, `users`,  
`agents/{id}`, `agents/{id}/inventory-changes`, `system-errors?agent_id=…`

---

## 3. UI (SPA)

| Marker / trasa | Wynik |
|---|---|
| Rozmiar `app.js` | ~249 KB (embedded) |
| `system-errors`, `windows_product_key`, `loadPoints`, `recovery-points` | obecne |
| `viewRestore`, `viewDataGuard`, `viewNakivo`, `snmp_oid`, `0.10.3` | obecne |
| Trasy: przegląd, sieć, computers, users, dataguard, zdarzenia, powiadomienia, raporty, nakivo, przywracanie, agenci, produkt, aktualizacje, licencje | komplet |

---

## 4. Dane i telemetria (próbka)

| Tabela / metryka | Wartość (audyt) |
|---|---|
| `security_events` | ~20 048 |
| `system_errors` | ~305 |
| `activity_sessions` | >0 |
| `agent_releases` 0.10.3 | published |
| Agenci MAPY / STRAŻ | **0.10.3** active |
| `backup_jobs` | 0 (brak konfiguracji Nakivo) |
| `notification_channels` | 0 (do skonfigurowania SMTP w UI) |
| `usb_events` | 0 (brak podłączeń w oknie) |

Komendy 6 h: `network_check_run` / `network_probe` / `wu_scan` / `collect_activity` — succeeded w większości; historyczne failed na części `self_update` / `remote_desktop` / `collect_inventory` (nie blokują bieżącego API).

---

## 5. OTA agentów (0.10.3)

| Host | Wynik OTA |
|---|---|
| STRAŻ | succeeded → **0.10.3** (active) |
| MAPY | po `signature_rejected` ponowne enqueue → **0.10.3** (active) |

Oba hosty na docelowej wersji po audycie (heartbeat potwierdzony).

---

## 6. Świadome ograniczenia (nie błędy)

1. **HelpDesk** — w produkcie (tickety/SLA/KB/chat/broadcast).  
2. **WWW Activity** — DNS + Chromium/Firefox + opcjonalne **UIA active-tab**; bez sniffera DPI L7.  
3. **WMI live charts** — heartbeat + sparkline 24h; nie ciągłe wykresy WMI.  
4. **Nakivo / SMTP / USB** — gotowe; wymagają konfiguracji / zdarzeń terenowych.  
5. **Network deep / AD / Mobile** — SNMP v3, NetFlow/IPFIX/sFlow, ACL DataGuard, LGPO/RSoP, `agent-android/` wdrożone; poza marketingiem: GPO na DC, Play listing, kernel MITM.

Szczegóły: [FEATURE-MATRIX.md](FEATURE-MATRIX.md), [PRODUKT.md](PRODUKT.md).

---

## 7. Follow-up po audycie kodu (subagenci)

Naprawione w kodzie po audycie głębokim:

1. **Network Run** — `POST …/checks/{id}/run` enqueue `network_check_run` jak scheduler (nie tylko panel).  
2. **Panel SNMP** — `skip` bez `consecutive_fails` / alertów (prawdziwy SNMP tylko przez agenta).  
3. **Activity / file-events** — honor `branch_id` roli `client` (privacy).  
4. **Branch policy** — zapis `print_cost_per_page` + `productivity_digest`.  
5. **Nakivo** — klient JSON-RPC `/c/router` + UNIQUE `(connection_id, external_id)` + upsert sync.  
6. Dokumentacja parity — obniżone zawyżone OK (SMART, udziały, produktywność, LAN, AgentProtect, allow_list).

## 8. Rekomendacje operatorskie

1. Skonfigurować SMTP + reguły `backup_rpo` / `check_down`.  
2. Podłączyć Nakivo Director; sync; restore z `recovery_job_id` w target.  
3. Utrzymywać agentów ≥ 0.10.3.  
4. `#/ustawienia/audyt` → „Weryfikuj łańcuch” + `arnetctl backup`.

---

*Audyt API smoke + przegląd kodu. Nie zastępuje testów akceptacyjnych u klienta końcowego.*
