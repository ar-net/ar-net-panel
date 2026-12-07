-- +goose Up
-- Sample published KB articles (HelpDesk end-user style) to reduce tickets.

INSERT INTO hd_kb_articles (tenant_id, title, body_md, tags, published)
SELECT NULL, v.title, v.body_md, v.tags, true
FROM (VALUES
(
  'Jak utworzyć i śledzić zgłoszenie HelpDesk',
  E'# Jak utworzyć ticket\n\n1. Zaloguj się do panelu Ar-Net (konto użytkownika / portal klienta).\n2. Wejdź w **HelpDesk → Nowy** albo napisz na skrzynkę HelpDesk (jeśli organizacja ma IMAP).\n3. Uzupełnij: **temat**, **priorytet**, **opis**, ewentualnie kategorię.\n4. Dołącz zrzut ekranu (Ctrl+V w komentarzu) lub załącznik — przyspiesza diagnozę.\n\n## Śledzenie statusu\n\n- Lista: **HelpDesk → Tickety**.\n- Statusy: open → pending / on_hold → resolved → closed.\n- SLA: terminy odpowiedzi i rozwiązania widać na karcie ticketa.\n\n## Wskazówki\n\n- Podaj nazwę komputera (hostname) — operator powiąże hosta (IM / Pulpit / Skrypty).\n- Awaria krytyczna: priorytet **critical** + telefon do IT według procedury lokalnej.\n- Naruszenia prawa / procedury → kanał **Sygnalista** (`/sygnalista`), nie HelpDesk.',
  ARRAY['helpdesk','ticket','start']
),
(
  'Załączniki i zrzuty ekranu w tickecie',
  E'# Załączniki\n\n1. Otwórz ticket → **Dodaj załącznik** albo wklej obraz ze schowka (**Ctrl+V**) w polu komentarza.\n2. Dozwolone: zrzuty PNG/JPEG, logi, małe dokumenty — według limitu panelu.\n3. Opisz w komentarzu, **co widać** na zrzucie (komunikat błędu, godzina).\n\n## Dobre praktyki\n\n- Zrób zrzut całego okna błędu (nie tylko fragment ikony).\n- Zasłoń dane wrażliwe (PESEL, hasła) przed wysłaniem.\n- Nie wysyłaj haseł w treści ticketa.',
  ARRAY['helpdesk','zalaczniki','screenshot']
),
(
  'Komputer wolno działa — co sprawdzić przed zgłoszeniem',
  E'# Szybka checklista\n\n1. **Restart** komputera (zapisz pracę).\n2. Sprawdź wolne miejsce na dysku C: (min. kilka GB).\n3. Zamknij zbędne przeglądarki / zakładki.\n4. Odłącz zbędne USB / dyski zewnętrzne.\n5. Sprawdź, czy problem jest tylko u Ciebie, czy u całego zespołu.\n\n## Kiedy zgłaszać ticket\n\n- Wolno od >1 dnia mimo restartu.\n- Częste zawieszanie / niebieski ekran.\n- Wysoki dysk / brak miejsca mimo czyszczenia.\n\nW tickecie podaj: hostname, od kiedy, czy po restarcie pomaga, zrzut Menedżera zadań (CPU/RAM).',
  ARRAY['stacja','wydajnosc','faq']
),
(
  'Drukarka nie drukuje — kroki diagnostyczne',
  E'# Drukowanie\n\n1. Sprawdź zasilanie i kabel / Wi‑Fi drukarki.\n2. Czy inne osoby drukują na tej samej kolejce?\n3. Usuń zadania w kolejce wydruku Windows i wyślij ponownie stronę testową.\n4. Sprawdź domyślną drukarkę w ustawieniach Windows.\n\n## Ticket HelpDesk\n\nPodaj: nazwę drukarki / kolejki, hostname, komunikat błędu, czy dotyczy jednego aplikacji (np. Word) czy wszystkich.\n\nOperator może zdalnie sprawdzić hosta (Pulpit) i polityki DataGuard (niektóre środowiska blokują USB-drukarki).',
  ARRAY['drukarka','faq','sprzet']
),
(
  'Brak internetu / Wi‑Fi / VPN',
  E'# Sieć lokalna\n\n1. Sprawdź ikonę sieci (Wi‑Fi / Ethernet).\n2. Wyłącz i włącz Wi‑Fi albo odłącz i podepnij kabel.\n3. Sprawdź, czy inni w biurze mają ten sam problem.\n4. Restart routera **tylko** jeśli jesteś do tego upoważniony.\n\n## VPN / praca zdalna\n\n1. Połącz VPN według instrukcji organizacji.\n2. Jeśli panel Ar-Net nie otwiera się — sprawdź allowlistę IP / VPN (panel bywa dostępny tylko z sieci firmowej).\n\nTicket: lokalizacja (biuro/dom), Wi‑Fi czy kabel, komunikat błędu, czy działa telefon komórkowy w tej sieci.',
  ARRAY['siec','wifi','vpn','faq']
),
(
  'Outlook / poczta nie działa',
  E'# Poczta\n\n1. Sprawdź internet (przeglądarka).\n2. Restart Outlooka.\n3. Sprawdź, czy skrzynka nie jest pełna.\n4. Wyślij wiadomość testową do siebie.\n\n## Ticket\n\n- Adres e-mail, klient (Outlook / web / telefon).\n- Komunikat błędu (zrzut).\n- Od kiedy; czy dotyczy wysyłki, odbioru, czy obu.\n\n**Uwaga:** HelpDesk Ar-Net nie zastępuje serwera poczty — to kanał do IT. Nagłówki e-mail mogą być zbierane przez agenta tylko gdy polityka Activity na to pozwala.',
  ARRAY['email','outlook','faq']
),
(
  'Prośba o instalację programu',
  E'# Instalacja oprogramowania\n\n1. Sprawdź w **Baza wiedzy**, czy program jest już na liście dozwolonych.\n2. Utwórz ticket kategorią typu **Oprogramowanie / instalacja**.\n3. Podaj: nazwę programu, wersję, uzasadnienie biznesowe, hostname.\n\n## Co robi IT\n\n- Sprawdza licencję / zgodność (Inventory / SAM).\n- Może wdrożyć MSI / WinGet zdalnie albo w oknie serwisowym.\n- Programy spoza listy mogą być zablokowane polityką.\n\nNie instaluj „z internetu” narzędzi administracyjnych bez zgody — może naruszać politykę bezpieczeństwa.',
  ARRAY['oprogramowanie','instalacja','licencje']
),
(
  'Konto Windows — hasło i blokada',
  E'# Hasło Windows\n\n1. Zmiana hasła: Ctrl+Alt+Del → Zmień hasło (w domenie AD według polityki).\n2. Konto zablokowane po wielu próbach → ticket lub kontakt z helpdeskiem (nie sygnalista).\n3. Hasło do **panelu Ar-Net** to osobne konto — nie mylić z logowaniem Windows.\n\n## Panel Ar-Net\n\n- Logowanie: e-mail + hasło + **TOTP**.\n- Utrata telefonu z TOTP → kody odzyskiwania lub reset przez administratora.\n\nZobacz też: artykuł „Reset hasła i logowanie do panelu”.',
  ARRAY['konto','windows','haslo','faq']
),
(
  'Zgoda na zdalny pulpit i maskowanie ekranu',
  E'# Zdalna pomoc\n\nGdy IT uruchamia sesję pulpitu:\n\n1. Na ekranie może pojawić się **prośba o zgodę** — zaakceptuj, jeśli oczekujesz pomocy.\n2. Operator może włączyć **maskę ekranu** lub ograniczyć lokalną mysz/klawiaturę — to normalne środki bezpieczeństwa.\n3. Możliwy transfer plików w sesji (dwukierunkowy) — pytaj, zanim coś skopiujesz.\n\n## Odmowa\n\nMożesz odrzucić sesję i dopisać komentarz w tickecie. Umów inny termin.\n\nNie udostępniaj pulpitu osobom spoza IT organizacji.',
  ARRAY['remote','pulpit','bezpieczenstwo']
),
(
  'USB zablokowany — DataGuard',
  E'# Dlaczego USB nie działa\n\nPolityka **DataGuard** może blokować zapis lub odczyt nośników (USB, dyski zewnętrzne, czasem telefony jako magazyn).\n\n## Co możesz zrobić\n\n1. Sprawdź, czy potrzebujesz tylko odczytu (czasem zapis jest blokowany).\n2. Użyj zatwierdzonego nośnika firmowego (jeśli jest lista allow).\n3. Zgłoś ticket z uzasadnieniem biznesowym — operator może wydać **tymczasowy unblock** z terminem.\n\nNie obchodź blokady narzędziami z internetu — jest to rejestrowane w audycie.',
  ARRAY['dataguard','usb','bezpieczenstwo']
),
(
  'Komunikaty IT i potwierdzenie przeczytania (ACK)',
  E'# Komunikaty (broadcast)\n\nIT może wysłać komunikat na stacje (tray / panel):\n\n- Informacyjny (opcjonalne potwierdzenie).\n- Wymagający **ACK** — potwierdź przeczytanie, gdy pojawi się przycisk.\n\nDotyczy m.in. regulaminów, RODO, komunikatów awaryjnych.\n\nHistoria i status ACK są widoczne dla operatorów. Brak ACK może być raportowany w module Regulacje / compliance.',
  ARRAY['komunikaty','ack','regulacje']
),
(
  'Chat i komunikator z IT',
  E'# Chat HelpDesk\n\n1. **HelpDesk → Chat** — wątki z IT.\n2. Możesz dopisywać wiadomości (również konto klienta w swoim zakresie).\n3. Do szczegółowej awarii lepiej założyć **ticket** (SLA, historia, powiązanie z hostem).\n\n## IM tray na komputerze\n\nOperator może wysłać krótką wiadomość na tray agenta. Odpowiedz zgodnie z instrukcją na ekranie.\n\nChat nie zastępuje zgłoszeń krytycznych poza godzinami — stosuj procedurę dyżuru IT.',
  ARRAY['chat','im','helpdesk']
),
(
  'Godziny pracy IT i priorytety SLA',
  E'# Czego oczekiwać\n\n- **Low / normal** — standardowa kolejka w godzinach pracy IT.\n- **High** — istotny wpływ na pracę zespołu.\n- **Critical** — przestój krytyczny / bezpieczeństwo — eskalacja według procedury.\n\nTerminy SLA (odpowiedź / rozwiązanie) widać na tickecie. Status **pending** / **on_hold** często oznacza oczekiwanie na informację od zgłaszającego lub dostawcę.\n\nPoza godzinami: tylko awarie krytyczne według lokalnej listy dyżurów.',
  ARRAY['sla','helpdesk','faq']
),
(
  'Sygnalista a HelpDesk — kiedy którego użyć',
  E'# Dwa różne kanały\n\n| Kanał | Do czego |\n|---|---|\n| **HelpDesk** (`/baza-wiedzy`, tickety) | Awaria IT, dostęp, sprzęt, oprogramowanie |\n| **Sygnalista** (`/sygnalista`) | Naruszenia prawa, procedur, bezpieczeństwo informacji; możliwa anonimowość |\n\nRetaliacja wobec sygnalisty jest zabroniona. Zgłoszenie IT „bo wolny komputer” na kanale sygnalisty będzie odrzucone / przekierowane.',
  ARRAY['sygnalista','helpdesk','compliance']
),
(
  'Portal klienta — co widzę jako użytkownik organizacji',
  E'# Konto client\n\nPo zalogowaniu widzisz dane **tylko swojej organizacji** (tenant):\n\n- własne / organizacyjne tickety,\n- podgląd agentów / sieci w zakresie uprawnień,\n- komunikaty i ACK,\n- czasem „moja aktywność” (jeśli włączone).\n\nNie widzisz innych klientów MSP. Wybór Atlas w panelu dotyczy operatorów — u Ciebie kontekst jest stały.\n\nProblemy z dostępem: ticket do swojego IT / opiekuna MSP.',
  ARRAY['portal','client','start']
),
(
  'Aktualizacje Windows i restart',
  E'# Windows Update\n\nIT może zlecić skan / instalację poprawek (WU) w oknie serwisowym.\n\n1. Gdy pojawi się prośba o restart — zapisz pracę i zrestartuj.\n2. Nie odkładaj krytycznych poprawek bezpieczeństwa bez uzgodnienia.\n3. Problemy po aktualizacji → ticket z numerami KB jeśli znasz.\n\nAgent Ar-Net raportuje brakujące KB do panelu — nie wyłączaj usługi agenta.',
  ARRAY['windows','aktualizacje','wu']
)
) AS v(title, body_md, tags)
WHERE NOT EXISTS (
  SELECT 1 FROM hd_kb_articles a
  WHERE a.tenant_id IS NULL AND lower(a.title) = lower(v.title)
);

-- +goose Down
DELETE FROM hd_kb_articles
WHERE tenant_id IS NULL AND title IN (
  'Jak utworzyć i śledzić zgłoszenie HelpDesk',
  'Załączniki i zrzuty ekranu w tickecie',
  'Komputer wolno działa — co sprawdzić przed zgłoszeniem',
  'Drukarka nie drukuje — kroki diagnostyczne',
  'Brak internetu / Wi‑Fi / VPN',
  'Outlook / poczta nie działa',
  'Prośba o instalację programu',
  'Konto Windows — hasło i blokada',
  'Zgoda na zdalny pulpit i maskowanie ekranu',
  'USB zablokowany — DataGuard',
  'Komunikaty IT i potwierdzenie przeczytania (ACK)',
  'Chat i komunikator z IT',
  'Godziny pracy IT i priorytety SLA',
  'Sygnalista a HelpDesk — kiedy którego użyć',
  'Portal klienta — co widzę jako użytkownik organizacji',
  'Aktualizacje Windows i restart'
);
