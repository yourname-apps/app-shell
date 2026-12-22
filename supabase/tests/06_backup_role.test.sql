-- R5: the backup role reads everything and can change nothing.
begin;
create extension if not exists pgtap with schema extensions;
select plan(6);

select ok(exists (select 1 from pg_roles where rolname = 'backup_reader'
                  and rolcanlogin and rolbypassrls and not rolsuper and not rolcreaterole and not rolcreatedb and not rolreplication),
  'backup_reader: can log in and read past row-level security, but has no admin powers');
select ok(pg_has_role('backup_reader', 'pg_read_all_data', 'member'), 'backup_reader can read all data');
select ok(not pg_has_role('backup_reader', 'pg_write_all_data', 'member')
          and not pg_has_role('backup_reader', 'app_write', 'member')
          and not pg_has_role('backup_reader', 'postgres', 'member'),
  'backup_reader holds no role that can write');
select ok(has_table_privilege('backup_reader', 'app_private.sample_items', 'SELECT')
          and has_table_privilege('backup_reader', 'audit.log', 'SELECT'),
  'backup_reader can read app tables and the audit log');
select ok(not has_table_privilege('backup_reader', 'app_private.sample_items', 'INSERT, UPDATE, DELETE, TRUNCATE'),
  'backup_reader cannot change rows');
select ok((select rolconfig from pg_roles where rolname = 'backup_reader') @> array['default_transaction_read_only=on'],
  'backup_reader sessions are read-only by default');

select * from finish();
rollback;
