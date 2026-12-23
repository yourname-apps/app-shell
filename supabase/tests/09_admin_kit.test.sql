-- S1, S3, S6: the admin kit's two new functions. Only the admin kit's role may call them,
-- only an owner or admin gets an answer, and the activity list never shows the data itself.
begin;
create extension if not exists pgtap with schema extensions;
select plan(12);

grant usage on schema extensions to app_admin;
do $$ declare f regprocedure; begin for f in select p.oid::regprocedure from pg_proc p join pg_depend d on d.classid = 'pg_proc'::regclass and d.objid = p.oid and d.deptype = 'e' join pg_extension e on e.oid = d.refobjid and e.extname = 'pgtap' loop execute format('grant execute on function %s to app_admin', f); end loop; end $$;

-- 1. Only the admin kit's role may call them
select ok(has_function_privilege('app_admin', 'api.admin_activity(text, integer)', 'EXECUTE')
          and not has_function_privilege('app_read', 'api.admin_activity(text, integer)', 'EXECUTE')
          and not has_function_privilege('app_write', 'api.admin_activity(text, integer)', 'EXECUTE')
          and not has_function_privilege('app_public', 'api.admin_activity(text, integer)', 'EXECUTE')
          and not has_function_privilege('anon', 'api.admin_activity(text, integer)', 'EXECUTE')
          and not has_function_privilege('authenticated', 'api.admin_overview(text)', 'EXECUTE')
          and not has_function_privilege('app_read', 'api.admin_overview(text)', 'EXECUTE'),
  'only the admin kit role can call the overview and the activity list');

-- People for the test (rolled back at the end)
select set_config('t.owner', app_private.bootstrap_owner('owner@example.com', 'Olivia Owner')::text, true);
insert into app_private.staff (email, name) values ('admin@example.com', 'Adam Admin'), ('coach@example.com', 'Cora Coach');
insert into app_private.staff_roles (staff_id, role_id)
  select id, 'admin' from app_private.staff where email = 'admin@example.com';
select set_config('t.coach', (select id::text from app_private.staff where email = 'coach@example.com'), true);

-- Three AI calls: an OK add (with a value that must never show), a refused add, a refused sign-in
insert into audit.ai_calls (actor, tool, input, result, ok) values
  (current_setting('t.owner'), 'add', '{"table":"sample_items","values":{"title":"SECRET-VALUE"}}', '{"id":1,"undo_id":7}', true),
  (current_setting('t.coach'), 'add', '{"table":"sample_items","values":{"title":"SECRET-VALUE"}}',
   '{"error":"Refused: your role does not allow add on \"sample_items\""}', false),
  ('unknown', 'refused', '{"step":"sign-in"}', '{"reason":"not active staff"}', false);

set local role app_admin;

-- ===== Overview: "me" =====
-- 2. The owner is told they are the owner
select is(api.admin_overview('Owner@Example.com') -> 'me' ->> 'owner', 'true', 'overview: the owner sees owner = true');
-- 3. An admin is told they are not the owner, with their own id
select ok((api.admin_overview('admin@example.com') -> 'me' ->> 'owner') = 'false'
          and (api.admin_overview('admin@example.com') -> 'me' ->> 'name') = 'Adam Admin',
  'overview: an admin sees owner = false and their own name');
-- 4. S1: staff without owner or admin get nothing
select throws_ok($$ select api.admin_overview('coach@example.com') $$, '42501', null, 'S1: a coach cannot open the admin kit');

-- ===== Activity =====
-- 5. Newest first, with names
select is((select string_agg(coalesce(x ->> 'who', '-'), ',' order by n)
             from jsonb_array_elements(api.admin_activity('owner@example.com', 3)) with ordinality as e(x, n)),
          '-,Cora Coach,Olivia Owner', 'activity: newest first, with the staff names');
-- 6. The table name comes through
select is(api.admin_activity('owner@example.com', 3) -> 2 ->> 'table', 'sample_items', 'activity: shows which table');
-- 7. Never the data that was read or written
select ok(api.admin_activity('owner@example.com', 3)::text not like '%SECRET-VALUE%',
  'S6: activity never shows the values read or written');
-- 8. The refusal message for failed calls
select ok(api.admin_activity('owner@example.com', 3) -> 1 ->> 'error' like '%does not allow add%',
  'activity: a refused call shows why');
-- 9. No error text for calls that worked
select ok(api.admin_activity('owner@example.com', 3) -> 2 -> 'error' = 'null'::jsonb, 'activity: no error text for calls that worked');
-- 10. A refused sign-in has no name (the log never held the email)
select ok(api.admin_activity('owner@example.com', 3) -> 0 -> 'who' = 'null'::jsonb
          and api.admin_activity('owner@example.com', 3) -> 0 ->> 'error' = 'not active staff',
  'activity: a refused sign-in shows no name, and why');
-- 11. Limits are kept between 1 and 200
select is(jsonb_array_length(api.admin_activity('owner@example.com', 0)), 1, 'activity: asking for 0 rows gives 1');
-- 12. S1: a coach cannot read the activity
select throws_ok($$ select api.admin_activity('coach@example.com', 10) $$, '42501', null, 'S1: a coach cannot read the activity');

reset role;
select * from finish();
rollback;
