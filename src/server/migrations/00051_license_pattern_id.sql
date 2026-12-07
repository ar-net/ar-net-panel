-- +goose Up
-- Link software_licenses to software_patterns for regex seat matching.

ALTER TABLE software_licenses
  ADD COLUMN IF NOT EXISTS pattern_id uuid REFERENCES software_patterns(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS software_licenses_pattern_idx
  ON software_licenses(pattern_id) WHERE pattern_id IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS software_licenses_pattern_idx;
ALTER TABLE software_licenses DROP COLUMN IF EXISTS pattern_id;
