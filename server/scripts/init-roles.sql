-- Bootstrap the non-superuser application role used by syz-server at runtime.
-- Because syz_app has NOBYPASSRLS, PostgreSQL enforces FORCE ROW LEVEL SECURITY
-- on every query regardless of WHERE clauses.
--
-- IMPORTANT: Change the password below before deploying to any non-local host:
--   ALTER ROLE syz_app WITH PASSWORD '<strong-random-password>';

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'syz_app') THEN
    CREATE ROLE syz_app LOGIN PASSWORD 'change_me_app_password'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
END
$$;

GRANT CONNECT ON DATABASE syz TO syz_app;
