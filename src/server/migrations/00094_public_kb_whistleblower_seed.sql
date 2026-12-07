-- +goose Up
-- Global published KB starters + ensure whistleblower default policy has body.

INSERT INTO hd_kb_articles (tenant_id, title, body_md, tags, published)
SELECT NULL, 'Jak zgłosić awarię IT (HelpDesk)',
E'## Zgłoszenie awarii\n\n1. Zaloguj się do panelu albo napisz na skrzynkę HelpDesk (jeśli skonfigurowano IMAP).\n2. Utwórz ticket: **HelpDesk → Nowy** — podaj temat, priorytet i opis.\n3. Jeśli znasz nazwę komputera, operator powiąże hosta (IM / Pulpit / Skrypty).\n\n**Nie używaj** kanału sygnalisty do awarii IT — służy on do naruszeń prawa / procedur.',
  ARRAY['helpdesk','start'], true
WHERE NOT EXISTS (
  SELECT 1 FROM hd_kb_articles a WHERE a.tenant_id IS NULL AND a.title = 'Jak zgłosić awarię IT (HelpDesk)'
);

INSERT INTO hd_kb_articles (tenant_id, title, body_md, tags, published)
SELECT NULL, 'Reset hasła i logowanie do panelu',
E'## Logowanie\n\n1. Adres panelu HTTPS musi być otwarty z allowlisty IP.\n2. E-mail + hasło + **TOTP** (aplikacja authenticator).\n3. Po pierwszym logowaniu zmień hasło jednorazowe.\n\n### Problemy\n- Zablokowane konto → kontakt z administratorem MSP.\n- Utrata TOTP → kody odzyskiwania zapisane przy aktywacji MFA.',
  ARRAY['konto','bezpieczeństwo'], true
WHERE NOT EXISTS (
  SELECT 1 FROM hd_kb_articles a WHERE a.tenant_id IS NULL AND a.title = 'Reset hasła i logowanie do panelu'
);

INSERT INTO hd_kb_articles (tenant_id, title, body_md, tags, published)
SELECT NULL, 'USB i nośniki (DataGuard) — co wolno użytkownikowi',
E'## Nośniki zewnętrzne\n\nPolityka organizacji może blokować zapis na USB / WPD / CD.\n\n- Próby zapisu są audytowane.\n- Tymczasowy odblok może wydać tylko operator (z TTL).\n- Pytania: ticket HelpDesk z kategorią „Dostęp / uprawnienia”.',
  ARRAY['dataguard','usb'], true
WHERE NOT EXISTS (
  SELECT 1 FROM hd_kb_articles a WHERE a.tenant_id IS NULL AND a.title = 'USB i nośniki (DataGuard) — co wolno użytkownikowi'
);

INSERT INTO hd_kb_articles (tenant_id, title, body_md, tags, published)
SELECT NULL, 'Zdalna pomoc — zgoda i bezpieczny pulpit',
E'## Remote desktop\n\nOperator może poprosić o sesję pulpitu HTML5.\n\n1. Na ekranie pojawi się prośba o **zgodę** (gdy włączone).\n2. Możliwa maska ekranu / blokada lokalnego wejścia według polityki.\n3. Transfer plików tylko w ramach sesji supportu.\n\nOdrzucenie sesji jest w porządku — zgłoś ticket z opisem problemu.',
  ARRAY['remote','helpdesk'], true
WHERE NOT EXISTS (
  SELECT 1 FROM hd_kb_articles a WHERE a.tenant_id IS NULL AND a.title = 'Zdalna pomoc — zgoda i bezpieczny pulpit'
);

UPDATE whistleblower_policies
SET title = COALESCE(NULLIF(trim(title), ''), 'Polityka zgłoszeń naruszeń (whistleblower)'),
    body_md = CASE
      WHEN length(trim(COALESCE(body_md, ''))) < 40 THEN
E'# Polityka zgłoszeń naruszeń\n\nNiniejszy kanał służy do poufnego zgłaszania:\n- naruszeń prawa,\n- naruszeń procedur wewnętrznych,\n- zagrożeń bezpieczeństwa informacji.\n\n## Zasady\n1. Zgłoszenia rozpatrywane są w poufności przez upoważnionych operatorów.\n2. Podanie danych kontaktowych jest **opcjonalne** (anonimowość).\n3. **Retaliacja** wobec zgłaszającego jest zabroniona.\n4. Kanał **nie** służy do awarii IT — użyj HelpDesk / bazy wiedzy.\n\n## Jak zgłosić\nWypełnij formularz na stronie publicznej `/sygnalista` (opcjonalnie `?slug=…`).\n\n## Publikacja treści w panelu\nOperator: `#/sygnalista` → **Edytuj politykę** → uzupełnij treść → enabled = tak.'
      ELSE body_md
    END,
    enabled = true,
    updated_at = now()
WHERE tenant_id IS NULL AND public_slug = 'default';

-- +goose Down
DELETE FROM hd_kb_articles
WHERE tenant_id IS NULL AND title IN (
  'Jak zgłosić awarię IT (HelpDesk)',
  'Reset hasła i logowanie do panelu',
  'USB i nośniki (DataGuard) — co wolno użytkownikowi',
  'Zdalna pomoc — zgoda i bezpieczny pulpit'
);
