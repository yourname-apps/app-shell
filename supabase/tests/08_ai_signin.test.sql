-- S1, S2: the AI tools let in only ACTIVE staff, and learn only their staff id.
begin;
create extension if not exists pgtap with schema extensions;
select plan(5);

grant usage on schema extensions to app_read;
do $$ declare f regprocedure; begin for f in select p.oid::regprocedure from pg_proc p join pg_depend d on d.classid = 'pg_proc'::regclass and d.objid = p.oid and d.deptype = 'e' join pg_extension e on e.oid = d.refobjid and e.extname = 'pgtap' loop execute format('grant execute on function %s to app_read', f); end loop; end $$;

-- 1. Only the AI's read role may ask
select ok(has_function_privilege('app_read', 'api.ai_whoami(text)', 'EXECUTE')
          and not has_function_privilege('app_write', 'api.ai_whoami(text)', 'EXECUTE')
          and not has_function_privilege('app_admin', 'api.ai_whoami(text)', 'EXECUTE')
          and not has_function_privilege('anon', 'api.ai_whoami(text)', 'EXECUTE'),
  'only the AI read role can check a sign-in');

select set_config('t.owner', app_private.bootstrap_owner('owner@example.com', 'Owner')::text, true);
insert into app_private.staff (email, name, active) values ('gone@example.com', 'Gone', false);

set local role app_read;
-- 2. Active staff: their id comes back (any letter case)
select is(api.ai_whoami('Owner@Example.com') ->> 'staff_id', current_setting('t.owner'), 'active staff get their staff id');
-- 3. Only the id: nothing else about the person
select is((select count(*)::int from jsonb_object_keys(api.ai_whoami('owner@example.com'))), 1, 'nothing but the id comes back');
-- 4. S2: a deactivated person is refused
select throws_ok($$ select api.ai_whoami('gone@example.com') $$, '42501', null, 'S2: a deactivated person is refused at sign-in');
-- 5. Someone who is not staff is refused
select throws_ok($$ select api.ai_whoami('stranger@example.com') $$, '42501', null, 'a stranger is refused at sign-in');
reset role;

select * from finish();
rollback;
