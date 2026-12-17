#!/bin/sh
# Bootstrap the non-superuser application role used by syz-server at runtime (C9).
#
# Because syz_app has NOBYPASSRLS, PostgreSQL enforces FORCE ROW LEVEL SECURITY
# on every query regardless of WHERE clauses.
#
# Runs automatically as a docker-entrypoint-initdb.d script on the FIRST start
# of an empty Postgres volume, and can be run by hand (or in CI) with:
#   PGHOST=127.0.0.1 PGPASSWORD=<owner pw> POSTGRES_USER=syz_admin POSTGRES_DB=syz \
#   SYZ_APP_DB_PASSWORD=<app pw> sh server/scripts/init-roles.sh
#
# Existing volume? initdb scripts do not run again. Change the password with:
#   docker compose exec postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
#     -c "ALTER ROLE syz_app WITH PASSWORD '<new password>'"
# and set the same value as SYZ_APP_DB_PASSWORD in .env.
set -eu

: "${SYZ_APP_DB_PASSWORD:?SYZ_APP_DB_PASSWORD must be set}"
: "${POSTGRES_USER:?POSTGRES_USER must be set}"
: "${POSTGRES_DB:?POSTGRES_DB must be set}"

psql -v ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  -v app_pw="$SYZ_APP_DB_PASSWORD" \
  -v db_name="$POSTGRES_DB" <<'SQL'
-- psql variables are not expanded inside DO blocks, so build statements with
-- format() and run them with \gexec; %L / %I quote the values safely.
SELECT format(
  'CREATE ROLE syz_app LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS',
  :'app_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'syz_app') \gexec

SELECT format('ALTER ROLE syz_app WITH LOGIN PASSWORD %L NOSUPERUSER NOBYPASSRLS', :'app_pw') \gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO syz_app', :'db_name') \gexec
SQL
