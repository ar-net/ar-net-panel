# Scenariusze „jak zrobić X” — Ar-Net Control Panel

Krótkie procedury operatorskie. Wymagania ogólne: panel ≥ 0.15.12, konto z TOTP, allowlista IP.  
Szczegóły: [USER-GUIDE.md](USER-GUIDE.md) · [ADMIN-GUIDE.md](ADMIN-GUIDE.md) · [AGENT-INSTALL.md](AGENT-INSTALL.md).

---

## 1. Dodać klienta (tenant)

1. Zaloguj się jako `admin`.  
2. Otwórz `#/klienci` → dodaj klienta (nazwa, slug).  
3. Opcjonalnie: dodaj **oddział** (branch) i przypisz lokalizację sieci.  
4. (Portal) Utwórz użytkownika roli `client` powiązanego z tenantem — przekaż e-mail + hasło jednorazowe bezpiecznym kanałem.  
5. Klient loguje się jak operator (TOTP + zmiana hasła) i widzi tylko swoje dane.

---

## 2. Wydać / podejrzeć klucz produktu `AR-…`

1. `#/o-programie` lub `#/agenci` → karta licencji klienta.  
2. Jeśli brak licencji — system tworzy ją przy pierwszym dostępie / zapisie (domyślne moduły + seats).  
3. **Podgląd klucza** → wpisz TOTP → skopiuj pełny `AR-…`.  
4. Brak podglądu („brak zapisanej kopii”) → **Edytuj** → „Wygeneruj nowy klucz (rotate)” (TOTP) — stary klucz przestaje działać przy nowych enrollach.  
5. Ustaw `agent_seats` i datę wsparcia według umowy.

API: `POST /api/v1/clients/{id}/product-license/reveal` · `PUT /api/v1/clients/{id}/product-license`.

---

## 3. Wdrożyć agentów u klienta

1. Upewnij się, że sieć klienta jest w `--agent-allow` / allowliście zakresu `agent`.  
2. Pobierz MSI/ZIP z `#/agenci` (lub użyj **Instalator** przy kliencie — gotowe komendy).  
3. Na hoście Windows (Administrator):

```powershell
msiexec /i ArNetAgent-<wersja>-x64.msi /qn `
  SERVER_URL=https://panel.firma.pl:9443 `
  LICENSE_KEY=AR-XXXXX-XXXXX-XXXXX-XXXXX
```

4. W `#/agenci` sprawdź status `active` i zużycie seats.  
5. Włącz politykę Activity / DataGuard według oddziału.

Pełna instrukcja: [AGENT-INSTALL.md](AGENT-INSTALL.md).

---

## 4. Zbudować mapę sieci

1. `#/siec` → dodaj **lokalizację** z CIDR oddziału klienta.  
2. Uruchom **discovery** / probe (panel lub agent w lokalizacji).  
3. Dodaj **checki** (PING/TCP/HTTP/SNMP) do krytycznych hostów.  
4. `#/siec/mapy` → utwórz mapę (private/public), dodaj urządzenia, ułóż węzły drag-and-drop.  
5. (Opcjonalnie) `#/siec/duplikaty` — wyczyść duplikaty po skanach.  
6. Skonfiguruj alerty w `#/powiadomienia` (np. `network_down`).

API: CRUD `/api/v1/network/maps`, drzewo `/network/tree`.

---

## 5. Raport produktywności per użytkownik

1. Wybierz kontekst klienta.  
2. `#/users/polityka` — włącz zbieranie Activity (i kategorie produktywności).  
3. Poczekaj na heartbeat / digest (digest dzienny od ~07:00 PL).  
4. `#/users` → wybierz konto Windows / host → widok produktywności / score / top apps.  
5. Eksport: CSV z widoku Users **lub** `#/raporty` → szablon Activity/produktywność z filtrem użytkownika i zakresu dat.  
6. Trend 30 dni: `#/users/…` (produktywność-trend).

Wymaga agenta z obsługą Activity (≥ 0.9.x; pełne WWW/UIA wg FEATURE-MATRIX).

---

## 6. Etykieta QR / Code128 / protokół majątku

1. Utwórz lub otwórz **asset** w Inventory (ewidencja majątku).  
2. W detailu:

| Przycisk | Wynik |
|---|---|
| QR | `GET /api/v1/assets/{id}/qr` (PNG; SVG z `?format=svg`) |
| Code128 | `/barcode` |
| Protokół PDF | `/protocol.pdf` |
| Drukuj etykiety | arkusz do druku (QR + barcode + tag) |

3. Naklej etykietę; skan QR prowadzi do URI `arnet://asset/{uuid}` (obsługa w ekosystemie Ar-Net / dokumentacji assets).

---

## 7. Regulacja — publikacja i ACK

1. `#/regulacje` — lista komunikatów (seed: RODO / monitoring / NIS2; możesz dodać własne wg UI).  
2. Otwórz `#/regulacje/{id}` — treść, PDF, status potwierdzeń.  
3. Użytkownicy / agenci potwierdzają ACK zgodnie z przepływem w module (broadcast / panel).  
4. Audytuj braki ACK przed audytem compliance.

---

## 8. Szybkie dodatkowe scenariusze

| Cel | Skrót |
|---|---|
| Remote HTML5 | `#/computers/{id}` → Remote (ew. Relay) |
| Patch Tuesday | `#/aktualizacje` → skan/instalacja; okno 20:00–02:00 |
| OTA agenta | `#/aktualizacje/ota` → podpisany ZIP |
| Tickety klienta | `#/helpdesk/tickety` lub portal `client` |
| USB block | `#/dataguard` → polityka block (+ allow_list) |
| Backup panelu | `sudo arnetctl backup` |
| Nowy operator | `sudo arnetctl admin create --email … --role operator` |
| Skrypt na hostach | Computers → Skrypty · [SCRIPTS.md](SCRIPTS.md) |
| HelpDesk wzorce | Atlas → HelpDesk → „Wzorce domyślne” (TOTP) |
| IMAP edycja | `#/helpdesk/poczta` → Edytuj (PATCH) |
| Publiczna KB | `/baza-wiedzy` — publikuj w `#/helpdesk/kb` (Opublikuj) |
| Sygnalista | `/sygnalista` — polityka w `#/sygnalista` → Edytuj |
| Obserwuj ticket | detail ticketa → Obserwuj / lista obserwujących |

---

## 9. HelpDesk — ticket z hostem i czasem

1. `#/helpdesk/tickety` → otwórz lub utwórz ticket.  
2. **Host** — powiąż agenta z tego samego klienta (Atlas).  
3. Dodaj komentarz + **Czas (min)**; suma `time_spent_total_min` w nagłówku.  
4. Skróty: IM tray / Pulpit / Skrypty gdy host ustawiony.  
5. **Obserwuj** — lista obserwujących; **Zatwierdzenie** — opcjonalnie wskaż approvera.

---

## Out of scope w howto

Procedury nie obejmują zapisu GPO na DC, listingu sklepu mobilnego ani sniffera DPI — patrz [ADMIN-GUIDE.md](ADMIN-GUIDE.md) §16.
