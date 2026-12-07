# Podręcznik administratora — Ar-Net Control Panel

**Wersja:** panel ≥ **0.14.2** · agent ≥ **0.12.1**  
**Odbiorca:** administrator MSP (`admin` / `operator`)  
**Katalog funkcji:** [FUNKCJE.md](FUNKCJE.md) · macierz: [FEATURE-MATRIX.md](FEATURE-MATRIX.md) · howto: [HOWTO.md](HOWTO.md)

Konsola WWW (SPA) + API `/api/v1`. Po zalogowaniu (e-mail + hasło + TOTP) wybierz kontekst **klienta** (tenant), gdy pracujesz jako MSP.

---

## 1. Klienci i tenanci

| Co | Gdzie |
|---|---|
| Lista / dodawanie klientów i oddziałów | `#/klienci` |
| Portal klienta (login roli `client`) | ten sam URL panelu; widzi tylko swój tenant / opcjonalnie jeden oddział |
| Kontekst tenanta w konsoli | pasek kontekstu u góry |

Oddziały (`branches`) izolują mapę, agentów i Activity. Role panelu: `admin` · `operator` · `readonly` · `client`.

API (skrót): CRUD klientów/oddziałów pod `/api/v1/clients…` (wymaga uprawnień admin dla zapisu).

---

## 2. Licencje produktu (seats / moduły)

Jeden klucz **`AR-…`** na klienta (`tenant_licenses`).

| Widok | Trasa / API |
|---|---|
| Lista licencji, seats, moduły | `#/o-programie` · `#/agenci` (karta) · `GET /product-licenses` |
| Podgląd pełnego klucza | TOTP → `POST /clients/{id}/product-license/reveal` |
| Edycja seats / rotate klucza | TOTP → `PUT /clients/{id}/product-license` |
| Bundel instalatora | `GET /clients/{id}/agent-installer` |

Domyślne moduły przy utworzeniu: `network`, `inventory`, `users`, `helpdesk`, `dataguard`.  
`agent_seats = 0` → bez limitu (∞ w UI). Enroll z `license_key` zlicza aktywnych agentów do puli.

**Osobno:** licencje oprogramowania na hostach (seats vs wzorce `software_patterns`) — `#/licencje` / Inventory, nie mylić z kluczem produktu `AR-…`.

---

## 3. Agenci i OTA

| Zadanie | Trasa |
|---|---|
| Lista, status, pobieranie MSI/ZIP | `#/agenci` |
| Szczegóły hosta (alias) | `#/computers/{id}/…` (= `#/agenci/{id}/…`) |
| Token legacy | `#/agenci` → Generuj token (TOTP) lub `arnetctl agent token` |
| Odwołanie | panel (TOTP) / `arnetctl agent revoke` |
| OTA / min. wersja | `#/aktualizacje/ota` |
| Windows Update | `#/aktualizacje` · per host `#/computers/{id}/patches` |
| Profile agentów | `#/platforma/profile-agentow` · API `/agent-profiles` |
| Dystrybucja MSI/EXE | `#/inventory/dystrybucja` |
| Skrypty remote | Computers → Skrypty · [SCRIPTS.md](SCRIPTS.md) |
| Power: Restart / Shutdown / WoL | komendy z panelu (agent ≥ 0.11.x) |

Zakładki hosta: Podstawowe · Sprzęt · Oprogramowanie · Usługi/SMART · Logi · Historia · Aktualizacje · Users · Administratorzy · Certyfikaty · Komendy · Remote.

Instalacja: [AGENT-INSTALL.md](AGENT-INSTALL.md).

---

## 4. Mapy sieci (Network)

| Funkcja | Trasa |
|---|---|
| Hub Network | `#/network` · `#/siec` |
| Lokalizacje / CIDR / discovery / checki | `#/siec` · `#/siec/{siteId}` |
| Mapy użytkownika / smart | `#/siec/mapy` · API `/network/maps`, `/network/tree` |
| Duplikaty urządzeń | `#/siec/duplikaty` |
| Chipy usług (PING/DNS/HTTP/SNMP/RDP/SSH/SMB) | lista urządzeń z `include=check_summary` |
| NetFlow / IPFIX / sFlow | `#/siec/netflow` |
| Syslog / traps / MIB / port-map / SNMPv3 | `#/siec/syslog` · `traps` · `mib-browser` · `port-maps` · `snmpv3` |
| Raport uptime | `#/siec/uptime-report` |

Checki: ICMP, TCP, HTTP, SNMP (+ OID), SNMP v3 (poświadczenia w panelu). Alerty down/latency z ACK.

---

## 5. Profile agentów i smart groups

| Obszar | Trasa / API |
|---|---|
| Profile (wiązania agent / oddział / AD) | `#/platforma/profile-agentow` · `/agent-profiles` |
| Smart groups Users | `#/users/smart-groups` · `/users/smart-groups` |
| Merge tożsamości Activity | `#/users/merge` · `POST /activity/users/merge` |
| Drzewo AD (+ tryb OU) | `#/users/ad-tree` · sync LDAP w Konektorach |

Profile porządkują politykę i grupowanie hostów bez ręcznego klikania każdego agenta.

---

## 6. Użytkownicy hosta / Activity / SmartTime

Wymaga włączonej polityki Activity (`#/users/polityka`) i agenta z odpowiednią wersją.

| Widok | Trasa |
|---|---|
| Hub Users | `#/users` · `#/users/podsumowanie` |
| Czas pracy | `#/users/czas` |
| Aplikacje | `#/users/aplikacje` |
| Strony WWW | `#/users/www` |
| Blokady / naruszenia | `#/users/blokady` · naruszenia w zakładkach |
| Wydruki / łącze / e-mail / screenshoty | odpowiadające zakładki Users |
| Produktywność / kategorie / digest / trend | `#/users/…` (produktywność, trend 30 dni) |
| RSoP / LGPO lokalne | `#/users/ad-rsop` (**bez zapisu GPO na DC**) |

Dane Activity i raporty można filtrować **per konto Windows** / host. Rola `client` widzi tylko swój tenant (i opcjonalnie oddział).

---

## 7. HelpDesk

| Funkcja | Trasa |
|---|---|
| Tickety / SLA / kategorie | `#/helpdesk` · `#/helpdesk/tickety` |
| KB / chat / komunikaty (ACK) | podtrasy HelpDesk |
| Skrzynki IMAP → ticket | konfiguracja w module HD |
| Raporty SLA | `#/helpdesk/raporty` |

Izolacja per klient SaaS. Portal `client` może tworzyć/komentować własne tickety.

---

## 8. DataGuard

| Funkcja | Trasa |
|---|---|
| Zdarzenia USB / polityki audit·block | `#/dataguard` |
| ACL / klasy urządzeń | `#/dataguard/acls` · `#/dataguard/device-policy` |
| BitLocker / Firewall | widok w inventory hosta |

Polityka trafia do agenta w heartbeat (`usb_policy`). File-audit: USB + udziały.  
**Ograniczenie:** ACL machine-wide (Deny_Write + klasy); bez per-logon SID.

---

## 9. Compliance — Regulacje

| Funkcja | Trasa / API |
|---|---|
| Lista komunikatów (RODO / monitoring / NIS2 seed) | `#/regulacje` |
| Treść + ACK użytkowników | `#/regulacje/{id}` |
| PDF | z widoku regulacji |

Migracja `00067_compliance_notices`. Potwierdzenia ACK są audytowane w procesie compliance.

---

## 10. Remote desktop

| Tryb | Opis |
|---|---|
| HTML5 soft-KVM | `#/computers/{id}` → Remote |
| Cloud Relay | dial-out agent → panel (`ARNET_RELAY_ENABLED`); viewer przez panel; status „via relay” |

To **nie** jest osobny produkt HelpDesk remote — sesja z konsoli Inventory.

---

## 11. Raporty

| Hub | `#/raporty` |
|---|---|
| Szablony | ~20 kinds (alerty, HD SLA, inventory, block, bandwidth, Activity…) |
| Parametry | from / to / branch / tenant |
| Harmonogramy | cron w UI |
| Eksport | CSV / PDF |

Raport produktywności per user: Users → produktywność / digest + eksport; albo szablon w `#/raporty` z filtrem konta.

---

## 12. Etykiety majątku (QR / Code128 / protokół)

Assets: ewidencja + załączniki.

| Akcja | Endpoint / UI |
|---|---|
| QR PNG/SVG | `GET /api/v1/assets/{id}/qr` |
| Code128 | `GET /api/v1/assets/{id}/barcode` |
| Protokół PDF | `GET /api/v1/assets/{id}/protocol.pdf` |
| Druk etykiet | przycisk w detail assetu |

URI zasobu: `arnet://asset/{uuid}`.

---

## 13. Alarmowanie i powiadomienia

| Obszar | Trasa |
|---|---|
| Security Event Log (4625…) | `#/zdarzenia` |
| Alerty panelu | lista + ACK/Close |
| Kanały SMTP / webhook / SMS / tray | `#/powiadomienia` |
| Reguły event→akcja | m.in. `network_down`, `backup_rpo`, `patch_critical`, `productivity_daily`, `block_violation` |

---

## 14. Kopie zapasowe

### Panel (PostgreSQL + sekrety)

```bash
sudo arnetctl backup
sudo arnetctl restore /ścieżka/arnet-….tar.enc   # wpisz PRZYWRÓĆ
```

- Timer: codziennie ~02:30, retencja 14 dni (`ARNET_BACKUP_KEEP_DAYS`)  
- Klucz: `/opt/arnet/secrets/backup_passphrase` — **poza serwerem**  
- Zawartość: `pg_dump`, `.env`, Caddyfile, `master_key`, CA agentów  

### Nakivo (extra — monitoring)

`#/nakivo` — podgląd ostatnich kopii z API Directora (read-only). Admin: zakładka **Połączenie API** + Synchronizuj (odczyt). Panel nie zmienia ustawień jobów w Nakivo. Restore — później (`#/przywracanie` → komunikat).

---

## 15. Ustawienia systemowe

| Temat | Gdzie |
|---|---|
| Allowlist IP | *Ustawienia → Allowlist* (+ Caddy `.env`) |
| Użytkownicy panelu | UI + `arnetctl admin create …` |
| Audyt (łańcuch hashy) | *Ustawienia → Audyt* · `arnetctl audit-verify` |
| System / o programie | `#/o-programie` |
| Konektory AD LDAP | UI Konektory (read-only sync) |

Operacje krytyczne zawsze z TOTP.

---

## 16. Out of scope (świadomie)

Nie są częścią monorepo / nie obiecuj klientowi jako równoważnik „pełnego RMM marketingowego”:

- Zapis GPO na Domain Controller (jest: RSoP + lokalne LGPO)  
- Oficjalny listing Google Play (jest: `agent-android/` w repo)  
- Kernel WFP callout / pełny TLS MITM wszystkich domen bez CA użytkownika  
- Sniffer DPI line-rate  
- Pełny kompilator MIB RFC 2578 (jest: importer SMIv2 subset)  
- SSO / WebAuthn — w planie  

Statusy: [FEATURE-MATRIX.md](FEATURE-MATRIX.md).
