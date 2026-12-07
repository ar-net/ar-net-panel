-- +goose Up
-- Seed SmartTime-style productivity categories + WWW/app example rules for tenants
-- that still have an empty taxonomy (idempotent; never overwrites custom categories).

INSERT INTO productivity_categories (tenant_id, name, level)
SELECT t.id, v.name, v.level
FROM tenants t
CROSS JOIN (VALUES
  ('Produktywne', 'productive'),
  ('Nieproduktywne', 'unproductive'),
  ('Neutralne', 'neutral')
) AS v(name, level)
WHERE NOT EXISTS (
  SELECT 1 FROM productivity_categories c WHERE c.tenant_id = t.id
);

-- Website / app pattern seeds (only for tenants that just received default categories
-- and still have zero rules). Patterns mirror typical SmartTime WWW examples.
WITH needy AS (
  SELECT c.tenant_id, c.id AS category_id, c.name AS category_name
  FROM productivity_categories c
  WHERE c.name IN ('Produktywne', 'Nieproduktywne', 'Neutralne')
    AND NOT EXISTS (
      SELECT 1 FROM productivity_rules r WHERE r.tenant_id = c.tenant_id
    )
),
patterns AS (
  SELECT * FROM (VALUES
    -- Produktywne WWW
    ('website', 'office.com', 'Produktywne'),
    ('website', 'microsoft365.com', 'Produktywne'),
    ('website', 'microsoftonline.com', 'Produktywne'),
    ('website', 'outlook.office', 'Produktywne'),
    ('website', 'teams.microsoft.com', 'Produktywne'),
    ('website', 'sharepoint.com', 'Produktywne'),
    ('website', 'docs.google.com', 'Produktywne'),
    ('website', 'drive.google.com', 'Produktywne'),
    ('website', 'mail.google.com', 'Produktywne'),
    ('website', 'notion.so', 'Produktywne'),
    ('website', 'atlassian.net', 'Produktywne'),
    ('website', 'atlassian.com', 'Produktywne'),
    ('website', 'trello.com', 'Produktywne'),
    ('website', 'asana.com', 'Produktywne'),
    ('website', 'monday.com', 'Produktywne'),
    ('website', 'slack.com', 'Produktywne'),
    ('website', 'zoom.us', 'Produktywne'),
    ('website', 'figma.com', 'Produktywne'),
    ('website', 'miro.com', 'Produktywne'),
    ('website', 'github.com', 'Produktywne'),
    ('website', 'gitlab.com', 'Produktywne'),
    ('website', 'bitbucket.org', 'Produktywne'),
    ('website', 'stackoverflow.com', 'Produktywne'),
    ('website', 'stackexchange.com', 'Produktywne'),
    ('website', 'developer.mozilla.org', 'Produktywne'),
    ('website', 'learn.microsoft.com', 'Produktywne'),
    ('website', 'docs.microsoft.com', 'Produktywne'),
    ('website', 'portal.azure.com', 'Produktywne'),
    ('website', 'console.aws.amazon.com', 'Produktywne'),
    ('website', 'cloud.google.com', 'Produktywne'),
    ('website', 'docker.com', 'Produktywne'),
    ('website', 'npmjs.com', 'Produktywne'),
    ('website', 'chatgpt.com', 'Produktywne'),
    ('website', 'claude.ai', 'Produktywne'),
    ('website', 'linkedin.com', 'Produktywne'),
    ('website', 'salesforce.com', 'Produktywne'),
    ('website', 'hubspot.com', 'Produktywne'),
    ('website', 'zendesk.com', 'Produktywne'),
    ('website', 'dropbox.com', 'Produktywne'),
    ('website', 'canva.com', 'Produktywne'),
    -- Nieproduktywne WWW
    ('website', 'facebook.com', 'Nieproduktywne'),
    ('website', 'fb.com', 'Nieproduktywne'),
    ('website', 'instagram.com', 'Nieproduktywne'),
    ('website', 'tiktok.com', 'Nieproduktywne'),
    ('website', 'youtube.com', 'Nieproduktywne'),
    ('website', 'youtu.be', 'Nieproduktywne'),
    ('website', 'netflix.com', 'Nieproduktywne'),
    ('website', 'disneyplus.com', 'Nieproduktywne'),
    ('website', 'spotify.com', 'Nieproduktywne'),
    ('website', 'twitch.tv', 'Nieproduktywne'),
    ('website', 'reddit.com', 'Nieproduktywne'),
    ('website', 'twitter.com', 'Nieproduktywne'),
    ('website', 'x.com', 'Nieproduktywne'),
    ('website', 'snapchat.com', 'Nieproduktywne'),
    ('website', 'pinterest.com', 'Nieproduktywne'),
    ('website', 'discord.com', 'Nieproduktywne'),
    ('website', 'web.whatsapp.com', 'Nieproduktywne'),
    ('website', 'messenger.com', 'Nieproduktywne'),
    ('website', 'steampowered.com', 'Nieproduktywne'),
    ('website', 'steamcommunity.com', 'Nieproduktywne'),
    ('website', 'allegro.pl', 'Nieproduktywne'),
    ('website', 'olx.pl', 'Nieproduktywne'),
    ('website', 'amazon.com', 'Nieproduktywne'),
    ('website', 'amazon.pl', 'Nieproduktywne'),
    ('website', 'ebay.com', 'Nieproduktywne'),
    ('website', 'zalando.pl', 'Nieproduktywne'),
    ('website', 'ceneo.pl', 'Nieproduktywne'),
    ('website', 'aliexpress.com', 'Nieproduktywne'),
    ('website', 'temu.com', 'Nieproduktywne'),
    ('website', '9gag.com', 'Nieproduktywne'),
    ('website', 'imgur.com', 'Nieproduktywne'),
    -- Neutralne WWW
    ('website', 'wikipedia.org', 'Neutralne'),
    ('website', 'wikimedia.org', 'Neutralne'),
    ('website', 'google.com', 'Neutralne'),
    ('website', 'google.pl', 'Neutralne'),
    ('website', 'bing.com', 'Neutralne'),
    ('website', 'duckduckgo.com', 'Neutralne'),
    ('website', 'weather.com', 'Neutralne'),
    ('website', 'accuweather.com', 'Neutralne'),
    ('website', 'meteo.pl', 'Neutralne'),
    ('website', 'imgw.pl', 'Neutralne'),
    ('website', 'maps.google.com', 'Neutralne'),
    ('website', 'openstreetmap.org', 'Neutralne'),
    ('website', 'translate.google.com', 'Neutralne'),
    ('website', 'deepl.com', 'Neutralne'),
    ('website', 'gov.pl', 'Neutralne'),
    ('website', 'zus.pl', 'Neutralne'),
    ('website', 'nbp.pl', 'Neutralne'),
    ('website', 'mbank.pl', 'Neutralne'),
    ('website', 'ing.pl', 'Neutralne'),
    ('website', 'onet.pl', 'Neutralne'),
    ('website', 'wp.pl', 'Neutralne'),
    ('website', 'interia.pl', 'Neutralne'),
    ('website', 'tvn24.pl', 'Neutralne'),
    ('website', 'bbc.com', 'Neutralne'),
    ('website', 'reuters.com', 'Neutralne'),
    ('website', 'medium.com', 'Neutralne'),
    -- Aplikacje
    ('app', 'code.exe', 'Produktywne'),
    ('app', 'devenv.exe', 'Produktywne'),
    ('app', 'idea64.exe', 'Produktywne'),
    ('app', 'winword.exe', 'Produktywne'),
    ('app', 'excel.exe', 'Produktywne'),
    ('app', 'powerpnt.exe', 'Produktywne'),
    ('app', 'outlook.exe', 'Produktywne'),
    ('app', 'teams.exe', 'Produktywne'),
    ('app', 'slack.exe', 'Produktywne'),
    ('app', 'notion.exe', 'Produktywne'),
    ('app', 'steam.exe', 'Nieproduktywne'),
    ('app', 'discord.exe', 'Nieproduktywne'),
    ('app', 'spotify.exe', 'Nieproduktywne'),
    ('app', 'explorer.exe', 'Neutralne')
  ) AS v(kind, pattern, category_name)
)
INSERT INTO productivity_rules (tenant_id, category_id, kind, pattern)
SELECT n.tenant_id, n.category_id, p.kind, p.pattern
FROM needy n
JOIN patterns p ON p.category_name = n.category_name
WHERE NOT EXISTS (
  SELECT 1 FROM productivity_rules r
  WHERE r.tenant_id = n.tenant_id AND r.kind = p.kind AND lower(r.pattern) = lower(p.pattern)
);

-- +goose Down
-- Keep seeded data (tenant-owned); no destructive rollback.
SELECT 1;
