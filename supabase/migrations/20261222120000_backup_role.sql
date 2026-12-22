-- =====================================================================
-- BACKUP ROLE (Phase 5, checklist rows R3, R4, R5)
-- The nightly backup (pg_dump in GitHub Actions) logs in as backup_reader:
--   - reads every table, view and sequence (pg_read_all_data), past row-level
--     security (bypassrls: pg_dump reads all rows of a table or none)
--   - can change nothing: no write grants, and every session is read-only
--   - no admin powers (no superuser, no creating roles or databases)
-- This migration sets NO password (a role without one can't log in). The
-- password is set once by hand, as a hash computed on your laptop, and lives
-- only in the password manager and a GitHub secret.
-- Recipe: Supabase's guide "pg_dump fails with 'query would be affected by
-- row-level security policy'".
-- =====================================================================
do $$
begin
  if not exists (select 1 from pg_catalog.pg_roles where rolname = 'backup_reader') then
    create role backup_reader with login bypassrls
      nosuperuser nocreatedb nocreaterole noreplication
      connection limit 2;   -- the nightly job needs one connection; nothing else should use it
  end if;
end
$$;

grant pg_read_all_data to backup_reader;
alter role backup_reader set default_transaction_read_only = on;   -- every session starts read-only
alter role backup_reader set statement_timeout = '15min';           -- a stuck backup can't hold the database
comment on role backup_reader is
  'Nightly backup (pg_dump): reads everything, writes nothing. Password only in the password manager and a GitHub secret.';
