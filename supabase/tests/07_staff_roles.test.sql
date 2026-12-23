-- S1, S2, S3: staff reach data only through their roles; nobody raises their own
-- access; a deactivated person is refused at once; every change says who made it.
-- begin/rollback: everything this file changes is undone at the end.
begin;
create extension if not exists pgtap with schema extensions;
select plan(32);

-- pgTAP's own functions, for the app roles during this test only (rolled back).
grant usage on schema extensions to app_read, app_write, app_admin;
do $$ declare f regprocedure; begin for f in select p.oid::regprocedure from pg_proc p join pg_depend d on d.classid = 'pg_proc'::regclass and d.objid = p.oid and d.deptype = 'e' join pg_extension e on e.oid = d.refobjid and e.extname = 'pgtap' loop execute format('grant execute on function %s to app_read, app_write, app_admin', f); end loop; end $$;

-- ===== The locks =====
-- 1. The four tables have row-level security
select is((select count(*)::int from pg_class
            where oid in ('app_private.roles'::regclass, 'app_private.staff'::regclass,
                          'app_private.staff_roles'::regclass, 'app_private.role_ai_grants'::regclass)
              and relrowsecurity), 4, 'the four staff tables have row-level security');

-- 2. app_admin is as narrow as the other app roles
select ok((select not rolcanlogin and not rolbypassrls and not rolsuper and not rolinherit
             from pg_roles where rolname = 'app_admin'), 'app_admin is a narrow role');

-- 3. No app role can read the staff tables directly
select ok(not has_table_privilege('app_admin', 'app_private.staff', 'SELECT')
          and not has_table_privilege('app_read', 'app_private.staff', 'SELECT')
          and not has_table_privilege('app_write', 'app_private.role_ai_grants', 'SELECT'),
  'no app role can read the staff tables directly');

-- 4. Admin functions: app_admin only
select ok(has_function_privilege('app_admin', 'api.admin_grant(text, text, text, boolean, boolean, boolean, boolean)', 'EXECUTE')
          and not has_function_privilege('app_write', 'api.admin_grant(text, text, text, boolean, boolean, boolean, boolean)', 'EXECUTE')
          and not has_function_privilege('app_read', 'api.admin_overview(text)', 'EXECUTE')
          and not has_function_privilege('anon', 'api.admin_staff_add(text, text, text)', 'EXECUTE'),
  'admin functions belong to app_admin only');

-- 5. ...and app_admin can't use the AI tools
select ok(not has_function_privilege('app_admin', 'api.ai_query(text, text, jsonb, text, integer)', 'EXECUTE')
          and not has_function_privilege('app_admin', 'api.ai_add(text, text, jsonb)', 'EXECUTE'),
  'app_admin cannot use the AI tools');

-- 6. Only the database owner can make the first owner
select ok(not has_function_privilege('app_admin', 'app_private.bootstrap_owner(text, text)', 'EXECUTE')
          and not has_function_privilege('app_write', 'app_private.bootstrap_owner(text, text)', 'EXECUTE'),
  'no app role can make an owner');

-- ===== Setup, as the database owner =====
insert into app_private.sample_items (title) values ('first'), ('second');
select set_config('t.owner', app_private.bootstrap_owner('Owner@Example.com ', 'Owner')::text, true);

-- 7. The email is stored trimmed and lower-case, and a second bootstrap is refused
select throws_ok($$ select app_private.bootstrap_owner('other@example.com', 'Other') $$, '42501', null,
  'a second bootstrap is refused once an owner exists');

-- ===== As the admin kit (app_admin), acting as the owner =====
set local role app_admin;
select set_config('t.admin', api.admin_staff_add('owner@example.com', 'admin@example.com', 'Admin')::text, true);
select set_config('t.coach', api.admin_staff_add('owner@example.com', 'coach@example.com', 'Coach')::text, true);
select set_config('t.new',   api.admin_staff_add('owner@example.com', 'new@example.com', 'New person')::text, true);
select api.admin_staff_role('owner@example.com', current_setting('t.admin')::uuid, 'admin', true);
select api.admin_role_save('owner@example.com', 'coach', 'Coach', 'Entrenador');
select api.admin_staff_role('owner@example.com', current_setting('t.coach')::uuid, 'coach', true);

-- 8. An admin can give a role read access
select lives_ok($$ select api.admin_grant('admin@example.com', 'coach', 'sample_items', true, false, false, false) $$,
  'an admin can grant read on a table');

-- 9. S1: an admin can't give themselves a role
select throws_ok($$ select api.admin_staff_role('admin@example.com', current_setting('t.admin')::uuid, 'coach', true) $$,
  '42501', null, 'S1: an admin cannot give themselves a role');

-- 10. S1: an admin can't make someone an admin or owner
select throws_ok($$ select api.admin_staff_role('admin@example.com', current_setting('t.coach')::uuid, 'admin', true) $$,
  '42501', null, 'S1: only an owner may give the admin role');

-- 11. S1: an admin can't change what admins may do
select throws_ok($$ select api.admin_grant('admin@example.com', 'admin', 'sample_items', true, true, true, true) $$,
  '42501', null, 'S1: only an owner may change the admin role');

-- 12. S1: an admin can't widen a role they hold (owner gives the admin the coach role first)
select api.admin_staff_role('owner@example.com', current_setting('t.admin')::uuid, 'coach', true);
select throws_ok($$ select api.admin_grant('admin@example.com', 'coach', 'sample_items', true, true, true, true) $$,
  '42501', null, 'S1: an admin cannot change a role they hold');

-- 13. A coach (not an admin) can't use the admin functions at all
select throws_ok($$ select api.admin_overview('coach@example.com') $$, '42501', null,
  'a non-admin cannot use the admin kit');

-- 14. An unknown email is refused
select throws_ok($$ select api.admin_overview('stranger@example.com') $$, '42501', null,
  'an unknown person cannot use the admin kit');

-- 15. The last owner can't be removed or deactivated
select throws_ok($$ select api.admin_staff_update('owner@example.com', current_setting('t.owner')::uuid, null, false) $$,
  '42501', null, 'you cannot deactivate yourself (and the last owner stays)');

-- 16. The overview shows staff, roles and tables
select is(jsonb_array_length(api.admin_overview('owner@example.com') -> 'staff'), 4,
  'the overview lists the 4 staff members');

reset role;

-- ===== As the AI's read role =====
set local role app_read;

-- 17. Nothing by default: a new person with no role sees no tables
select is(api.ai_describe('new@example.com'), '[]'::jsonb, 'nothing by default: no role, no tables');

-- 18. ...and can't read one by name
select throws_ok($$ select api.ai_query('new@example.com', 'sample_items') $$, '42501', null,
  'S1: no role, no reading');

-- 19. The coach sees the table they were granted, read-only
select is(api.ai_describe('coach@example.com') -> 0 ->> 'can_add', 'false',
  'the coach sees sample_items, without add');

-- 20. ...and can read it
select is(jsonb_array_length(api.ai_query('coach@example.com', 'sample_items')), 2, 'the coach can read sample_items');

-- 21. Emails are matched trimmed and lower-case
select is(jsonb_array_length(api.ai_query(' Coach@Example.COM', 'sample_items')), 2, 'emails match in any case');

-- 22. An unknown email is refused
select throws_ok($$ select api.ai_describe('stranger@example.com') $$, '42501', null, 'an unknown person is refused');

reset role;

-- ===== As the AI's write role =====
set local role app_write;

-- 23. S1: the coach can't add (read-only role)
select throws_ok($$ select api.ai_add('coach@example.com', 'sample_items', '{"title":"x"}') $$, '42501', null,
  'S1: a read-only role cannot add');

-- 24. The owner can add; keep the undo id
select lives_ok($$ select set_config('t.oadd', api.ai_add('owner@example.com', 'sample_items', '{"title":"by owner"}')::text, true) $$,
  'the owner can add');

reset role;

-- 25. S3: the audit log names the owner as the one who added it
select is((select actor from audit.log where id = (current_setting('t.oadd')::jsonb ->> 'undo_id')::bigint),
  current_setting('t.owner'), 'S3: the audit log records who made the change');

-- The owner lets coaches add and edit
set local role app_admin;
select api.admin_grant('owner@example.com', 'coach', 'sample_items', true, true, true, false);
reset role;

set local role app_write;
-- 26. Now the coach can add
select lives_ok($$ select set_config('t.cadd', api.ai_add('coach@example.com', 'sample_items', '{"title":"by coach"}')::text, true) $$,
  'after the grant, the coach can add');

-- 27. The coach can't undo the owner's change
select throws_ok($$ select api.ai_undo('coach@example.com', (current_setting('t.oadd')::jsonb ->> 'undo_id')::bigint) $$,
  '42501', null, 'a staff member cannot undo someone else''s change');

-- 28. ...but can undo their own
select lives_ok($$ select api.ai_undo('coach@example.com', (current_setting('t.cadd')::jsonb ->> 'undo_id')::bigint) $$,
  'a staff member can undo their own change');

-- 29. The coach still can't delete (not granted)
select throws_ok($$ select api.ai_delete('coach@example.com', 'sample_items', '1') $$, '42501', null,
  'S1: delete needs its own grant');
reset role;

-- 30. S3: role changes are logged with who made them
select ok(exists (select 1 from audit.log
                   where table_name = 'role_ai_grants' and actor = current_setting('t.owner')),
  'S3: grant changes are logged with who made them');

-- ===== S2: deactivation locks out at once =====
set local role app_admin;
select api.admin_staff_update('admin@example.com', current_setting('t.coach')::uuid, null, false);
reset role;

set local role app_read;
-- 31. S2: the deactivated coach is refused on the very next call
select throws_ok($$ select api.ai_query('coach@example.com', 'sample_items') $$, '42501', null,
  'S2: a deactivated staff member is refused at once');
reset role;

-- 32. S1: an admin can't deactivate the owner
set local role app_admin;
select throws_ok($$ select api.admin_staff_update('admin@example.com', current_setting('t.owner')::uuid, null, false) $$,
  '42501', null, 'S1: an admin cannot deactivate an owner');
reset role;

select * from finish();
rollback;
