-- +goose Up
CREATE TABLE IF NOT EXISTS hd_kb_categories (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  slug text NOT NULL,
  name text NOT NULL,
  sort_order int NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, slug)
);
CREATE UNIQUE INDEX IF NOT EXISTS hd_kb_categories_global_slug
  ON hd_kb_categories (slug) WHERE tenant_id IS NULL;

ALTER TABLE hd_kb_articles
  ADD COLUMN IF NOT EXISTS category_id uuid REFERENCES hd_kb_categories(id) ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS hd_kb_ratings (
  id bigserial PRIMARY KEY,
  article_id uuid NOT NULL REFERENCES hd_kb_articles(id) ON DELETE CASCADE,
  voter_key text NOT NULL,
  helpful boolean NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (article_id, voter_key)
);
CREATE INDEX IF NOT EXISTS hd_kb_ratings_article ON hd_kb_ratings(article_id);

CREATE TABLE IF NOT EXISTS hd_approval_workflows (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  description text NOT NULL DEFAULT '',
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS hd_approval_workflow_steps (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workflow_id uuid NOT NULL REFERENCES hd_approval_workflows(id) ON DELETE CASCADE,
  step_order int NOT NULL,
  name text NOT NULL DEFAULT '',
  approver_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  note_template text NOT NULL DEFAULT '',
  UNIQUE (workflow_id, step_order)
);

INSERT INTO hd_kb_categories (tenant_id, slug, name, sort_order)
SELECT NULL, v.slug, v.name, v.sort_order
FROM (VALUES
  ('helpdesk', 'HelpDesk i zgłoszenia', 10),
  ('stacje', 'Stacje robocze', 20),
  ('siec', 'Sieć i dostęp', 30),
  ('poczta', 'Poczta i konta', 40),
  ('bezpieczenstwo', 'Bezpieczeństwo / DataGuard', 50),
  ('portal', 'Portal i komunikacja', 60)
) AS v(slug, name, sort_order)
WHERE NOT EXISTS (
  SELECT 1 FROM hd_kb_categories c WHERE c.tenant_id IS NULL AND c.slug = v.slug
);

UPDATE hd_kb_articles a SET category_id = c.id
FROM hd_kb_categories c
WHERE a.tenant_id IS NULL AND a.category_id IS NULL AND c.tenant_id IS NULL
  AND (
    (c.slug = 'helpdesk' AND a.tags && ARRAY['helpdesk','ticket','zgloszenie','sla']::text[])
    OR (c.slug = 'stacje' AND a.tags && ARRAY['windows','pc','drukarka','software','wu']::text[])
    OR (c.slug = 'siec' AND a.tags && ARRAY['siec','vpn','wifi','network']::text[])
    OR (c.slug = 'poczta' AND a.tags && ARRAY['outlook','poczta','haslo','password']::text[])
    OR (c.slug = 'bezpieczenstwo' AND a.tags && ARRAY['usb','dataguard','rd','zdalny']::text[])
    OR (c.slug = 'portal' AND a.tags && ARRAY['chat','ack','portal','sygnalista']::text[])
  );

INSERT INTO hd_approval_workflows (tenant_id, name, description)
SELECT NULL, 'Dwustopniowa (kierownik → admin)', 'Krok 1: dowolny operator/kierownik · Krok 2: admin'
WHERE NOT EXISTS (SELECT 1 FROM hd_approval_workflows WHERE tenant_id IS NULL AND name = 'Dwustopniowa (kierownik → admin)');

INSERT INTO hd_approval_workflow_steps (workflow_id, step_order, name, note_template)
SELECT w.id, 1, 'Akceptacja merytoryczna', 'Proszę o akceptację wniosku'
FROM hd_approval_workflows w
WHERE w.tenant_id IS NULL AND w.name = 'Dwustopniowa (kierownik → admin)'
  AND NOT EXISTS (SELECT 1 FROM hd_approval_workflow_steps s WHERE s.workflow_id = w.id AND s.step_order = 1);

INSERT INTO hd_approval_workflow_steps (workflow_id, step_order, name, note_template)
SELECT w.id, 2, 'Akceptacja administracyjna', 'Finalna akceptacja IT'
FROM hd_approval_workflows w
WHERE w.tenant_id IS NULL AND w.name = 'Dwustopniowa (kierownik → admin)'
  AND NOT EXISTS (SELECT 1 FROM hd_approval_workflow_steps s WHERE s.workflow_id = w.id AND s.step_order = 2);

-- +goose Down
DROP TABLE IF EXISTS hd_approval_workflow_steps;
DROP TABLE IF EXISTS hd_approval_workflows;
DROP TABLE IF EXISTS hd_kb_ratings;
ALTER TABLE hd_kb_articles DROP COLUMN IF EXISTS category_id;
DROP TABLE IF EXISTS hd_kb_categories;
