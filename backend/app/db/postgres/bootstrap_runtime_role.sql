-- Execute as a database administrator before applying migrations.
-- Set each password with psql's `\password <role>` prompt or a secret manager;
-- never place role passwords in this file or in Git. The backup role's
-- BYPASSRLS is sensitive: it exists only to read a complete logical dump.
DO $role$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'complyguard_app') THEN
        CREATE ROLE complyguard_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
    END IF;
END
$role$;
ALTER ROLE complyguard_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

DO $role$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'complyguard_backup') THEN
        EXECUTE 'CREATE ROLE complyguard_backup LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION BYPASSRLS';
    END IF;
END
$role$;
ALTER ROLE complyguard_backup LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION BYPASSRLS;
