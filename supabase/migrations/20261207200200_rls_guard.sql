-- =====================================================================
-- 3. ROW-LEVEL SECURITY GUARD (checklist row R1)
-- Two layers:
--   a) an event trigger switches RLS on the moment any app table is created;
--   b) app_private.tables_without_rls() lists any table that still lacks it,
--      and the database tests in step 6 fail the build if that list isn't empty.
-- =====================================================================

-- Schemas run by Supabase itself. The guard leaves these alone.
create or replace function app_private.is_managed_schema(schema_name text)
returns boolean
language sql
immutable
set search_path = ''
as $$
  select schema_name in (
           'pg_catalog', 'information_schema', 'auth', 'storage', 'realtime',
           'extensions', 'graphql', 'graphql_public', 'net', 'vault',
           'pgsodium', 'pgsodium_masks', 'cron', 'pgbouncer',
           'supabase_functions', 'supabase_migrations')
      or schema_name like 'pg\_%'
      or schema_name like '\_%';
$$;

-- (a) Runs after every CREATE TABLE and switches row-level security on.
create or replace function app_private.rls_auto_enable()
returns event_trigger
language plpgsql
security definer
set search_path = pg_catalog
as $$
declare
  cmd record;
begin
  for cmd in
    select * from pg_event_trigger_ddl_commands()
     where command_tag in ('CREATE TABLE', 'CREATE TABLE AS', 'SELECT INTO')
       and object_type in ('table', 'partitioned table')
  loop
    if cmd.schema_name is null or app_private.is_managed_schema(cmd.schema_name) then
      continue;
    end if;
    execute format('alter table %s enable row level security', cmd.object_identity);
    raise notice 'row-level security switched on for %', cmd.object_identity;
  end loop;
end;
$$;

drop event trigger if exists app_rls_auto_enable;
create event trigger app_rls_auto_enable
  on ddl_command_end
  when tag in ('CREATE TABLE', 'CREATE TABLE AS', 'SELECT INTO')
  execute function app_private.rls_auto_enable();

-- (b) Lists every app table that still lacks row-level security. Must return nothing.
create or replace function app_private.tables_without_rls()
returns table (table_schema text, table_name text)
language sql
stable
set search_path = ''
as $$
  select n.nspname::text, c.relname::text
    from pg_catalog.pg_class c
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
   where c.relkind in ('r', 'p')          -- ordinary and partitioned tables
     and not c.relrowsecurity
     and not app_private.is_managed_schema(n.nspname)
   order by 1, 2;
$$;
