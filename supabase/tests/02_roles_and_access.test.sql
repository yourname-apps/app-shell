-- C1, C3, R5: the app roles are narrow, and nothing outside the api schema is reachable.
begin;
create extension if not exists pgtap with schema extensions;
select plan(11);

-- 1. The three app roles can't log in, skip RLS, act as superuser or inherit rights
select is(
  (select count(*)::int from pg_roles
    where rolname in ('app_read', 'app_write', 'app_public')
      and not rolcanlogin and not rolbypassrls and not rolsuper and not rolinherit),
  3,
  'C1: the three app roles are narrow');

-- 2. The Data API (authenticator) is allowed to switch to them
select ok(
  pg_has_role('authenticator', 'app_read', 'MEMBER')
  and pg_has_role('authenticator', 'app_write', 'MEMBER')
  and pg_has_role('authenticator', 'app_public', 'MEMBER'),
  'the Data API can switch to the three app roles');

-- 3. App roles can't even look inside the audit schema
select ok(
  not has_schema_privilege('app_read', 'audit', 'USAGE')
  and not has_schema_privilege('app_write', 'audit', 'USAGE')
  and not has_schema_privilege('app_public', 'audit', 'USAGE'),
  'app roles cannot see the audit schema');

-- 4. ...or inside the private helper schema
select ok(
  not has_schema_privilege('app_read', 'app_private', 'USAGE')
  and not has_schema_privilege('app_write', 'app_private', 'USAGE')
  and not has_schema_privilege('app_public', 'app_private', 'USAGE'),
  'app roles cannot see the app_private schema');

-- 5. R5: no API role has rights on any table or view outside the api schema
select is_empty($$
  select n.nspname, c.relname, r.rolname
    from pg_class c
    join pg_namespace n on n.oid = c.relnamespace
   cross join (values ('anon'), ('authenticated'), ('app_read'), ('app_write'), ('app_public')) as r(rolname)
   where c.relkind in ('r', 'p', 'v', 'm')
     and n.nspname <> 'api'
     and not app_private.is_managed_schema(n.nspname)
     and has_table_privilege(r.rolname, c.oid, 'SELECT,INSERT,UPDATE,DELETE')
$$, 'R5: API roles have no rights on tables outside the api schema');

-- 6. app_write may undo
select ok(has_function_privilege('app_write', 'api.undo(bigint)', 'EXECUTE'),
  'app_write can call api.undo');

-- 7. ...and nobody else may
select ok(
  not has_function_privilege('app_read', 'api.undo(bigint)', 'EXECUTE')
  and not has_function_privilege('app_public', 'api.undo(bigint)', 'EXECUTE')
  and not has_function_privilege('anon', 'api.undo(bigint)', 'EXECUTE')
  and not has_function_privilege('authenticated', 'api.undo(bigint)', 'EXECUTE'),
  'only app_write can call api.undo');

-- 8. A new function in api is NOT open to everyone by default
create function api.test_probe() returns int language sql as 'select 1';
select ok(not has_function_privilege('anon', 'api.test_probe()', 'EXECUTE'),
  'new api functions are closed until granted on purpose');

-- 9. C3 / one-role tokens: a service account's token gets exactly its one role
insert into auth.users (id, aud, role)
  values ('11111111-1111-1111-1111-111111111111', 'authenticated', 'authenticated');
insert into app_private.service_accounts (user_id, db_role, purpose)
  values ('11111111-1111-1111-1111-111111111111', 'app_read', 'test only');
select is(
  app_private.custom_access_token_hook(
    '{"user_id":"11111111-1111-1111-1111-111111111111","claims":{"role":"authenticated"}}'::jsonb
  ) #>> '{claims,role}',
  'app_read',
  'one-role tokens: a service account gets exactly its one role');

-- 10. ...and everyone else keeps their normal role
select is(
  app_private.custom_access_token_hook(
    '{"user_id":"22222222-2222-2222-2222-222222222222","claims":{"role":"authenticated"}}'::jsonb
  ) #>> '{claims,role}',
  'authenticated',
  'one-role tokens: ordinary users are unchanged');

-- 11. Only the sign-in service may run the token hook
select ok(
  has_function_privilege('supabase_auth_admin', 'app_private.custom_access_token_hook(jsonb)', 'EXECUTE')
  and not has_function_privilege('authenticated', 'app_private.custom_access_token_hook(jsonb)', 'EXECUTE')
  and not has_function_privilege('anon', 'app_private.custom_access_token_hook(jsonb)', 'EXECUTE'),
  'only the sign-in service can run the token hook');

select * from finish();
rollback;
