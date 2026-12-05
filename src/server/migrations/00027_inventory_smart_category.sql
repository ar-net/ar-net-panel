-- +goose Up
-- Allow SMART disk health diffs recorded by inventory_diff.diffSmart.
ALTER TABLE inventory_changes DROP CONSTRAINT IF EXISTS inventory_changes_category_check;
ALTER TABLE inventory_changes ADD CONSTRAINT inventory_changes_category_check
  CHECK (category = ANY (ARRAY['software'::text, 'hardware'::text, 'disk'::text, 'smart'::text, 'other'::text]));

-- +goose Down
ALTER TABLE inventory_changes DROP CONSTRAINT IF EXISTS inventory_changes_category_check;
ALTER TABLE inventory_changes ADD CONSTRAINT inventory_changes_category_check
  CHECK (category = ANY (ARRAY['software'::text, 'hardware'::text, 'disk'::text, 'other'::text]));
