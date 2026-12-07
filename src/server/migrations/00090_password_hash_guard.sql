-- +goose Up
-- Block accidental/raw SQL overwrites of users.password_hash (smoke scripts, ad-hoc psql).
-- Intentional changes must set LOCAL arnet.allow_password_change='on' in the same transaction
-- (store.SetPasswordTx does this). INSERT of new users is unaffected.

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION users_guard_password_hash() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.password_hash IS DISTINCT FROM OLD.password_hash THEN
    IF current_setting('arnet.allow_password_change', true) IS DISTINCT FROM 'on' THEN
      RAISE EXCEPTION 'password_hash update blocked: use application SetPasswordTx / admin reset-password --force (set arnet.allow_password_change=on)'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS users_password_hash_guard ON users;
CREATE TRIGGER users_password_hash_guard
  BEFORE UPDATE OF password_hash ON users
  FOR EACH ROW EXECUTE FUNCTION users_guard_password_hash();

-- +goose Down
DROP TRIGGER IF EXISTS users_password_hash_guard ON users;
DROP FUNCTION IF EXISTS users_guard_password_hash();
