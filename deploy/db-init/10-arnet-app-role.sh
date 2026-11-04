#!/bin/bash
# Uruchamiane przez obraz postgres TYLKO przy pierwszej inicjalizacji wolumenu.
# Tworzy rolę aplikacji arnet_app (DML, bez DDL). audit_log: tylko INSERT/SELECT (nadawane w migracjach).
set -euo pipefail
APP_PW="$(cat "${ARNET_APP_PASSWORD_FILE:-/run/secrets/db_app_password}")"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -v app_pw="$APP_PW" <<'SQL'
SELECT format('CREATE ROLE arnet_app LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', :'app_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arnet_app') \gexec
ALTER ROLE arnet_app LOGIN;
REVOKE ALL ON DATABASE arnet FROM PUBLIC;
GRANT CONNECT ON DATABASE arnet TO arnet_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL
echo "arnet: rola arnet_app utworzona"
