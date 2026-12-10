# Instrukcja użytkownika — Ar-Net Control Panel

**Wersja panelu:** ≥ 0.15.12 · **Agent Windows:** ≥ 0.13.5  
Dla operatorów MSP, adminów i kont `client`. Procedury techniczne: [HOWTO.md](HOWTO.md) · [ADMIN-GUIDE.md](ADMIN-GUIDE.md).

---

## 1. Start dnia

1. Otwórz panel (HTTPS) z allowlisty IP.  
2. Zaloguj się (e-mail + hasło + TOTP).  
3. Wybierz **klienta (Atlas)** w górnym przełączniku — większość list i skryptów dziedziczy ten kontekst.  
4. Sprawdź **Przegląd** (status hostów, alerty, OTA).

---

## 2. Sieć

| Co zrobić | Gdzie |
|---|---|
| Discovery / lokalizacje CIDR | `#/siec` |
| Mapy (układ, align, compact) | `#/siec/mapy` |
| Checki PING/TCP/HTTP/SNMP | karta urządzenia / lokalizacja |
| NetFlow / IPFIX / sFlow | widoki ruchu (gdy włączone na collectorze) |
| Narzędzia PPM na mapie | `#/siec` → narzędzia kontekstowe |

---

## 3. Inventory / CMDB

| Co zrobić | Gdzie |
|---|---|
| Lista hostów / inventory HW/SW | `#/agenci`, `#/computers/…` |
| Ewidencja majątku (assets) | `#/assets` |
| Typy + atrybuty własne | typ assetu → atrybuty; detail assetu |
| QR / Code128 / protokół PDF | detail assetu |
| Offline scanner / mobile scan | Inventory → skany; app Android |
| WinGet / WU | karta hosta / plany aktualizacji |

---

## 4. Users / SmartTime

| Co zrobić | Gdzie |
|---|---|
| Czas pracy / aplikacje / WWW | `#/users` |
| Polityka Activity / produktywność | `#/users/polityka` |
| Blokady WWW (PAC) | polityka Users |
| Moja aktywność (self-service) | `#/moja-aktywnosc` |
| Raport logowań z filtrem konta | `#/raporty` → `login_audit` / `security_summary` + picker konta |

---

## 5. DataGuard

| Co zrobić | Gdzie |
|---|---|
| Zdarzenia USB / file-audit | DataGuard |
| Polityka klas urządzeń / Deny_Write | polityka DG (Atlas → mapa → host) |
| ACL per użytkownik (SID) | principals + agent ≥ 0.13.5 |
| Tymczasowy unblock USB | DataGuard → temp unblock |

---

## 6. HelpDesk

| Co zrobić | Gdzie |
|---|---|
| Tickety (lista / nowy / detail) | `#/helpdesk/tickety` |
| Powiązanie z hostem + IM / Pulpit / Skrypty | detail ticketa → Host |
| Logowanie czasu (min) | komentarz + pole „Czas (min)” |
| Obserwujący (watchers) | detail → Obserwuj |
| Zatwierdzenia (approver + łańcuch kroków) | detail → Zatwierdzenie (kolejne kroki) |
| Kategorie / personel | `#/helpdesk/kategorie` |
| SLA | `#/helpdesk/sla` |
| Pola własne | `#/helpdesk/pola` |
| Zastępstwa (+ usuwanie) | `#/helpdesk/zastepstwa` |
| Wzorce domyślne (kategorie/SLA/pola/KB) | hub HelpDesk → „Wzorce domyślne” (wybierz Atlas) |
| KB — publikacja | `#/helpdesk/kb` → Nowy (Opublikuj=tak) lub „Opublikuj” przy szkicu → `/baza-wiedzy` |
| Poczta IMAP (dodaj / edytuj / usuń) | `#/helpdesk/poczta` |
| Chat / komunikaty | `#/helpdesk/chat`, `#/helpdesk/komunikaty` |
| KPI / raporty HD | `#/helpdesk/kpi`, `#/helpdesk/raporty` |
| Sygnalista — publikacja polityki | `#/sygnalista` → Edytuj politykę (treść + enabled) → `/sygnalista` |

**Konto `client`:** własne tickety + komentarze + odpowiedź w chat; bez logowania czasu i bez zmian statusu/hosta.

---

## 7. Alarmy i raporty

1. `#/powiadomienia` — reguły, kanały, quiet hours.  
2. `#/raporty` — ~130 kinds, favorites, spaces, historia.  
3. Filtr konta Windows działa w raportach logowań / security.

---

## 8. Skrypty i Remote

| Co zrobić | Gdzie |
|---|---|
| Biblioteka / uruchomienie multi-host | `#/skrypty` (tenant z Atlas lub z hosta) |
| Sesja pulpitu (consent, mask, pliki) | karta hosta / ticket → Pulpit |
| IM tray | karta hosta / ticket → IM |

---

## 9. Portal klienta i mobile

- Konta `client` widzą tylko swój tenant.  
- Android: enroll + inventory scan (Play listing poza zakresem produktu).  
- Publiczne (theme Ar-Net jak WWW/dokumentacja): `/dokumentacja`, `/changelog`, `/sygnalista`, `/baza-wiedzy`.  
- Pusta KB / polityka: najpierw opublikuj w panelu (powyżej); migracja 00094 wstawia globalne artykuły startowe.

---

## 10. Czego produkt świadomie nie robi

Kernel MITM WWW, pełny kompilator MIB RFC, netTools w stylu klasycznych konsol IT, listing w Google Play, wbudowany SMTP „jak Outlook”, speech/XML raportów, restore Nakivo (monitoring read-only). Szczegóły: [FEATURE-GAP.md](FEATURE-GAP.md).
