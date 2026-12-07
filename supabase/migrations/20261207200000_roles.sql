-- =====================================================================
-- 1. ROLES (checklist rows C1 and C3)
-- No app, form or AI ever uses the owner account. Back-end code gets a
-- short-lived token for exactly ONE of these three roles:
--   app_read   : may read views in the api schema only
--   app_write  : may call audited write functions in the api schema only
--   app_public : may call insert-only functions for public forms
-- Each app grants each role exactly what it needs, object by object.
-- =====================================================================

-- Roles belong to the whole server and survive a database reset,
-- so each one is created only if it doesn't exist yet.
do $$
begin
  if not exists (select from pg_roles where rolname = 'app_read') then
    create role app_read nologin noinherit;    -- nologin: nobody can sign in as it directly
  end if;
  if not exists (select from pg_roles where rolname = 'app_write') then
    create role app_write nologin noinherit;
  end if;
  if not exists (select from pg_roles where rolname = 'app_public') then
    create role app_public nologin noinherit;
  end if;
end
$$;

-- The Data API logs in as "authenticator" and then switches to the role named in
-- the request's token. This line allows it to switch to our three roles.
grant app_read, app_write, app_public to authenticator;

-- All three may look inside the api schema. They get no rights on anything in it
-- until an app grants them, object by object.
grant usage on schema api to app_read, app_write, app_public;

-- Stop runaway queries: the Data API applies these limits to each role.
alter role app_read   set statement_timeout = '5s';
alter role app_write  set statement_timeout = '5s';
alter role app_public set statement_timeout = '3s';

-- A private schema for the shell's internal helpers. The Data API never shows it.
create schema if not exists app_private;
revoke all on schema app_private from public;

-- Postgres lets EVERYONE run a new function by default. Turn that off in our schemas:
-- each function must be granted on purpose.
alter default privileges in schema api         revoke execute on functions from public;
alter default privileges in schema app_private revoke execute on functions from public;

-- The public schema is not shown by the Data API (step 4). Take away the broad
-- rights Supabase gives the anon and authenticated roles there, so nothing put in
-- public later can leak by accident.
revoke all on schema public from anon, authenticated;
alter default privileges in schema public revoke all on tables    from anon, authenticated;
alter default privileges in schema public revoke all on functions from anon, authenticated;
alter default privileges in schema public revoke all on sequences from anon, authenticated;
