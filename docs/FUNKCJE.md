# Ar-Net Control Panel — opis funkcji (katalog produktowy)

**Wersja:** panel ≥ **0.15.0** · agent Windows ≥ 0.13.4 · data: 2026-12-07  
**Forma:** katalog funkcji Ar-Net — moduły, krótkie wprowadzenie, lista funkcji z sensem biznesowym.  
**Źródło prawdy technicznej:** [FEATURE-MATRIX.md](FEATURE-MATRIX.md) · parytet: [FEATURE-AUDIT.md](FEATURE-AUDIT.md)

Ar-Net Control Panel to konsola MSP do utrzymania IT: sieć, inwentaryzacja, aktywność użytkowników, ochrona nośników, HelpDesk i alarmowanie — w jednym panelu WWW, z agentami Windows (mTLS) i izolacją tenantów.

Moduły można łączyć w abonamencie; zarządzanie odbywa się z jednej konsoli (rola `admin` / `operator` / `client`).

---

## Przegląd modułów

| Moduł | Rola |
|---|---|
| **Network** | Odkrywanie i monitoring sieci, mapy (lokalizacje / user / smart), SNMP, Syslog/traps, NetFlow, raporty |
| **Inventory** | Sprzęt i oprogramowanie, licencje seats + klucz produktu AR-…, MSI, zasoby IT, remote HTML5, skaner offline |
| **Users** | Czas pracy, aplikacje, WWW, blokady, wydruki, łącze, e-mail, screenshoty |
| **SmartTime** | Produktywność, kategorie, digest, trendy — widok dla przełożonych i MSP |
| **DataGuard** | USB i nośniki, audyt plików, polityki block/allow, ACL, grupy AD |
| **HelpDesk** | Tickety, SLA/KPI, KB, chat, komunikaty z ACK, poczta IMAP |
| **Alarmowanie** | Reguły event→akcja, e-mail/webhook/SMS/tray, dźwięk w przeglądarce |
| **Extra** | Nakivo (podgląd kopii API), Mobile MDM light, OTA agenta |

---

## 1. Network — monitoring i wizualizacja sieci

Moduł Network monitoruje usługi TCP/IP, liczniki SNMP i WMI, zdarzenia Windows oraz urządzenia sieciowe. Sieć jest odkrywana automatycznie (CIDR / probe) i prezentowana na interaktywnej mapie lokalizacji. Przeznaczony dla operatorów MSP i administratorów sieci.

### Odkrywanie i wizualizacja

| Funkcja | Opis |
|---|---|
| Skanowanie / discovery | Wykrywanie hostów i usług w zakresach CIDR lokalizacji; probe z panelu lub agenta. |
| Mapa sieci | Interaktywna mapa oddziałów — status urządzeń, przeciąganie węzłów, szybki podgląd. |
| Mapy użytkownika / smart | `network_maps` (private/public) + członkowie; UI `#/siec/mapy`, drzewo `/network/tree`. |
| Check summary / chipy | `include=check_summary` — PING/DNS/HTTP/SNMP/RDP/SSH/SMB na liście urządzeń. |
| Duplikaty urządzeń | `GET /network/devices/duplicates` + `#/siec/duplikaty`. |
| Oddziały / lokalizacje | `network_sites` z CIDR; oddziały MSP (branches) dla izolacji klientów. |
| Wielu administratorów | RBAC (`admin` / `operator` / `client`) + łańcuch audytu operacji. |

### Monitoring

| Funkcja | Opis |
|---|---|
| PING / TCP / HTTP | Sprawdzanie dostępności i czasu odpowiedzi; harmonogram w panelu. |
| SMB / POP3 / IMAP / SQL | Dodatkowe rodzaje checków (TCP / banner) dla typowych usług biznesowych. |
| SNMP v1/v2c | GET sysDescr/uptime/ifNumber oraz własne OID; trendy ifIn/ifOut. |
| SNMP v3 | Poświadczenia authNoPriv/authPriv (AES-256-GCM w panelu); GET na agencie SharpSnmpLib. |
| Liczniki WMI (live) | CPU, RAM, dysk i przepustowość sieci (`live_*`, `live_net_bps`) w heartbeatcie. |
| Event Log / usługi | Błędy Security/System/Application; snapshot usług i alert przy zmianie stanu. |
| Syslog | Kolektor UDP/TCP (RFC 3164/5424), przegląd zdarzeń w UI. |
| SNMP traps | Odbiornik UDP + dekodowanie BER, lista trapów w module Sieć. |
| Port mapping | Mapowanie portów switchy — CRUD i widok w panelu. |
| NetFlow / IPFIX / sFlow | Agregaty dzienne + kolektory UDP: **NetFlow v5**, **IPFIX v10** (`ARNET_IPFIX_LISTEN`), **sFlow v5** (`ARNET_SFLOW_LISTEN`) + opcjonalny POST ingest. |
| MIB Browser | Import JSON (`oid_tree`) oraz **plików SMIv2 `.mib`/`.txt`** (subset OBJECT-TYPE / MODULE-IDENTITY); wyszukiwanie OID, wskazówki ifDescr. |

### Alerty i raporty sieci

| Funkcja | Opis |
|---|---|
| Reguły event→akcja | Progi i zdarzenia (down, latency, live_*, trap…) → kanały powiadomień. |
| Powiadomienia | E-mail (SMTP serwera + kanały), webhook, Teams, Slack, SMS (gateway), tray (`desktop_notify`), zapis do pliku, SNMP trap wychodzący; quiet hours. |
| Raport dostępności | Uptime % z historii statusu urządzeń (np. 7 dni), eksport. |

---

## 2. Inventory — sprzęt, oprogramowanie i zasoby

Moduł Inventory automatycznie zbiera dane o komputerach Windows: konfigurację sprzętową, listę programów i aktualizacji, klucze, SMART, udziały i konta lokalne. Umożliwia audyt licencji, dystrybucję MSI/EXE, ewidencję majątku IT oraz zdalny podgląd pulpitu (HTML5).

### Inwentaryzacja

| Funkcja | Opis |
|---|---|
| Lista aplikacji i Windows Update | Rejestr + WUA; skan i instalacja patchy (bulk w module Aktualizacje). |
| Numery seryjne / klucze | S/N sprzętu, Windows Product ID/OEM, Office/M365 partial, wybrane vendor DigitalProductID. |
| Szczegóły HW | Płyta, CPU, RAM, dyski, adaptery — widok per host. |
| SMART | Status, FailurePredictStatus oraz atrybuty (temp, reallocated, POH). |
| Udziały SMB | `Win32_Share` w inventory. |
| Konta lokalne / administratorzy | Lista kont i członkostwa w grupie Administratorzy. |
| Autostart / Task Scheduler | Pozycje Run oraz zadania. |
| Historia zmian | Instalacje/deinstalacje/zmiany wersji SW oraz zmiany HW/SMART. |

### Licencje i dystrybucja

| Funkcja | Opis |
|---|---|
| Licencje / seats | Porównanie zakupionych stanowisk z instalacjami (substring lub **regex** z katalogu wzorców). |
| Licencja produktu per klient | Jeden klucz `AR-…` na tenanta (`tenant_licenses`); enroll `LICENSE_KEY`; reveal dla admina; UI `#/o-programie` + Agenci. |
| Profile agentów | `agent_profiles` + bindings (agent/branch/AD); UI `#/platforma/profile-agentow`. |
| Baza wzorców oprogramowania | Seed globalny + CRUD per tenant; katalog rośnie wraz z wdrożeniami. |
| Dystrybucja MSI/EXE | Upload paczek, `deploy_msi`, katalog self-service dla roli `client`. |
| Deinstalacja MSI | Komenda `uninstall_msi` na agencie. |

### Zasoby IT i skan

| Funkcja | Opis |
|---|---|
| Ewidencja majątku (assets) | Typy, atrybuty, CRUD, załączniki, import/CSV. |
| Etykiety QR / Code128 / protokół | QR PNG, Code128 SVG, `protocol.pdf`, druk etykiet (`/assets/{id}/qr`, `/barcode`, `/protocol.pdf`). |
| Skaner offline | Skrypt PowerShell + sesje importu JSON (bez agenta online). |
| Skan plików użytkownika | Media / archiwa / EXE według polityki `file_scan`. |
| Remote desktop | Soft-KVM HTML5 + **Cloud Relay dial-out** (agent łączy się wychodząco; bez inbound NAT). |
| Mobile MDM | Rejestracja, tokeny enroll, lock/wipe/unlock + companion **`agent-android/`** (Kotlin). Listing Play poza hostingiem. |
| Regulacje prawne | `compliance_notices` (RODO/monitoring/NIS2) + ACK + PDF; UI `#/regulacje`. |

---

## 3. Users — monitoring aktywności

Moduł Users raportuje rzeczywisty czas pracy, użycie aplikacji, wizyty WWW, wydruki, nagłówki poczty i ruch sieciowy użytkowników Windows. Umożliwia blokowanie aplikacji i stron oraz rejestrację naruszeń polityk.

| Funkcja | Opis |
|---|---|
| Czas pracy / przerwy | Sesje active/idle z agenta. |
| Aplikacje | Czas aktywny i uruchomiony; procesy z podniesionymi uprawnieniami. |
| Blokowanie aplikacji | Reguły + egzekucja (kill) na agencie. |
| Odwiedzane WWW | DNS + historia Chromium/Firefox + **UIA active-tab** (tytuł/URL foreground); per konto Windows. |
| Blokada WWW | Hosts/NRPT + strona HTTP/HTTPS + WFP; **PAC + lokalny proxy**; tryb **deny-default + allowlist**; listy static/dynamic. |
| Naruszenia blokad | Raport prób wejścia na zablokowane domeny / uruchomienia aplikacji. |
| Wydruki + koszty | Audyt wydruków i koszt za stronę w polityce. |
| Nagłówki e-mail | Outlook COM, pliki .eml, Thunderbird. |
| Użycie łącza | Ruch LAN/Internet (NIC + TcpTable + top PID). |
| Screenshoty | Okresowe JPEG według polityki aktywności. |
| Dostęp przełożonych | Rola `client` + filtr `windows_accounts` / oddział. |
| Smart groups / merge | `user_smart_groups` + scalanie tożsamości (`activity_user_identities`); UI `#/users/smart-groups`, `#/users/merge`. |
| Synchronizacja AD | LDAP/LDAPS read-only → użytkownicy, grupy, członkostwa; drzewo AD + tryb OU. |
| RSoP / polityka lokalna | Inventory `gpresult` + lokalne szablony LGPO/registry (proxy, USB, blokady) — bez zapisu na DC. |

**Poza zakresem Users:** sniffer DPI L7 line-rate; kernel WFP callout / TLS MITM wszystkich domen bez CA użytkownika.

---

## 4. SmartTime — produktywność i czas

SmartTime wizualizuje dane zebrane przez Users: kategorie produktywności, scoring, digest dzienny i trendy — w przeglądarce, z myślą o przełożonych i raportach MSP.

| Funkcja | Opis |
|---|---|
| Kategorie produktywności | CRUD kategorii własnych + reguł (produktywne / neutralne / nieproduktywne) mapujących app/WWW. |
| Scoring | Wynik per użytkownik Windows (usage × reguły); filtr `account`; CSV. |
| Odwiedzone strony | Domeny/URL z czasem i kategorią; raporty i UI per konto Windows. |
| Digest dzienny | Automatyczny przegląd top aplikacji i kont (≥ 07:00 PL). |
| Trend | Wykres ~30 dni `productive_pct` (reguły × usage) z filtrem użytkownika. |
| Dane w WWW | Te same źródła co Users — jeden agent, dwa widoki (operacyjny / managerski). |

---

## 5. DataGuard — ochrona nośników i portów

DataGuard ogranicza wyciek danych przez USB i inne klasy urządzeń: audyt podłączeń i operacji na plikach, polityki block/allow, ACL oraz targetowanie oddziału lub grupy AD (po sync LDAP).

| Funkcja | Opis |
|---|---|
| Lista urządzeń / USB | Zdarzenia podłączenia i odłączenia. |
| Audyt operacji | Historia operacji na nośnikach i udziałach sieciowych. |
| Polityki audit / block | Deny_Write lub AllowDeviceIDs (lista dozwolonych ID). |
| ACL R/W/X | Uprawnienia per principal; enqueue `apply_dataguard_acls` do agentów. |
| Mapa / grupa AD | Polityki powiązane z oddziałem lub `ad_group_id` (best-effort po `logged_on`). |
| Klasy urządzeń | Blokada Bluetooth / imaging / WPD / CD itd. |
| Alerty | Podłączenie nośnika, operacje na plikach. |
| BitLocker / Firewall | Widok stanu z inventory (bez zarządzania BitLockerem z panelu). |

**Uwaga:** baseline klas urządzeń jest machine-wide (HKLM). Od 0.15.0 polityki per principal (`dataguard_device_policy_principals`) są aplikowane przy logonie do HKU\{SID} (DenyDeviceClasses / RemovableStorage) — bez GPO DC i bez kernel filter drivera.

---

## 6. HelpDesk — wsparcie użytkowników

HelpDesk prowadzi zgłoszenia, SLA, bazę wiedzy, chat i komunikaty do agentów (tray) z potwierdzeniem odczytu. Poczta IMAP może tworzyć tickety automatycznie.

| Funkcja | Opis |
|---|---|
| Tickety | Tworzenie, lista, statusy, priorytety; źródło ręczne lub e-mail. |
| Kategorie + personel | Przypisanie operatorów do kategorii. |
| Załączniki | Upload/download plików do ticketu. |
| IMAP → ticket | Poller skrzynek TLS; tworzenie zgłoszeń z wiadomości. |
| SLA / KPI | Polityki SLA oraz widgety (open, breach, aging, resolved). |
| Baza wiedzy | Artykuły Markdown: szkic / publikacja, tagi, edycja treści. |
| Chat | Wątki i wiadomości operator ↔ klient. |
| Komunikaty (broadcast) | Wiadomość do agentów (`hd_message`); dostarczenie + ACK odczytu. |
| Remote | Dostęp HTML5 jest w Inventory/Computers (operacyjny). |

---

## 7. Alarmowanie

Wspólna warstwa powiadomień dla Network, Inventory, Users i DataGuard.

| Funkcja | Opis |
|---|---|
| Reguły alertów | Warunki na zdarzeniach i metrykach → jedna lub wiele akcji. |
| Kanały | SMTP, webhook, SMS gateway, powiadomienie pulpitu agenta, zapis do pliku, SNMP trap. |
| Przeglądarka | Notification API + opcjonalny dźwięk (także bez zgody Notification). |
| Audyt | Historia alertów, ACK; centrum `#/alarmowanie`. |
| Raporty / podsumowania | Hub `#/raporty` (CSV/PDF + harmonogramy): m.in. patch, uptime, licencje, WWW/app/czas, produktywność, USB, **alerty**, **HelpDesk SLA**, **snapshot inventory**, naruszenia blokad, łącze. Filtry dat/oddział; Activity `#/users/podsumowanie`. |

---

## 8. Platforma, agent i dodatki

| Funkcja | Opis |
|---|---|
| Agent Windows | .NET 8, mTLS, heartbeat, komendy podpisane, OTA ECDSA. |
| Paczka instalacyjna per klient | Osobny MSI/ZIP z wbudowanym adresem panelu i kluczem AR-… danego tenanta (pobieranie z O programie / Agenci). |
| Ochrona agenta | Auto-start, failure recovery, ACL usługi i katalogu instalacji. |
| Backup panelu | `arnetctl backup` — zrzut konfiguracji/DB według procedury. |
| Nakivo (extra) | Read-only podgląd ostatnich kopii z API Directora; bez zmiany ustawień; restore później. |
| SaaS / MSP | Izolacja tenantów, oddziały, allowlist IP, TOTP. |

---

## Mapa funkcji vs moduły

| Obszar funkcji | Network | Inventory | Users | SmartTime | DataGuard | HelpDesk |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| Discovery / mapa / checki / SNMP / Syslog / NetFlow v5 | ● | | | | | |
| HW/SW / WU / licencje / MSI / assets / remote | | ● | | | | |
| Czas / app / WWW / blokady / druk / e-mail / łącze | | | ● | ○ | | |
| Produktywność / digest / trend | | | ○ | ● | | |
| USB / ACL / polityki nośników | | | | | ● | |
| Tickety / KB / chat / broadcast / SLA | | | | | | ● |
| Alerty event→akcja | ● | ● | ● | ● | ● | ● |

● = główny moduł · ○ = dane współdzielone / widok uzupełniający

---

## Świadomie poza zakresem monorepo

- Zapis GPO na Domain Controller (jest: RSoP + lokalne LGPO/registry)  
- Oficjalny listing Google Play (jest: `agent-android/` w repo)  
- Kernel-mode WFP callout / pełny TLS MITM wszystkich domen bez CA (jest: PAC + lokalny proxy + CA + deny-default)  
- Sniffer DPI line-rate (jest: process + UIA enrichment)  
- Pełny kompilator MIB RFC 2578 (jest: importer SMIv2 subset `.mib`)  

---

## Powiązane dokumenty

- [README.md](README.md) — indeks dokumentacji  
- [ADMIN-GUIDE.md](ADMIN-GUIDE.md) — podręcznik administratora  
- [HOWTO.md](HOWTO.md) — scenariusze operatorskie  
- [PRODUKT.md](PRODUKT.md) — dokumentacja operatorska  
- [FEATURE-MATRIX.md](FEATURE-MATRIX.md) — status wdrożenia  
- [FEATURE-AUDIT.md](FEATURE-AUDIT.md) — audyt pokrycia funkcji  
- [SCRIPTS.md](SCRIPTS.md) — biblioteka skryptów  
- Strona oferty (osobny katalog): [`website/arnet/`](../website/arnet/) → docelowo [ar-net.info](https://ar-net.info/)
