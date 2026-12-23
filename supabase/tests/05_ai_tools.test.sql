-- C3: the AI tools can do exactly six things, on listed tables only, and nothing else.
-- Since Phase 7 every tool takes the signed-in staff member's email (p_staff); here an owner.
-- begin/rollback: everything this file changes is undone at the end.
begin;
create extension if not exists pgtap with schema extensions;
select plan(18);

-- pgTAP's own functions, for app_read and app_write during this test only (rolled back).
grant usage on schema extensions to app_read, app_write;
do $$ declare f regprocedure; begin for f in select p.oid::regprocedure from pg_proc p join pg_depend d on d.classid = 'pg_proc'::regclass and d.objid = p.oid and d.deptype = 'e' join pg_extension e on e.oid = d.refobjid and e.extname = 'pgtap' loop execute format('grant execute on function %s to app_read, app_write', f); end loop; end $$;

-- 1-2. The list and the call log are locked tables
select ok((select relrowsecurity from pg_class where oid = 'app_private.ai_tables'::regclass), 'the AI table list has row-level security');
select ok((select relrowsecurity from pg_class where oid = 'audit.ai_calls'::regclass), 'the AI call log has row-level security');

-- 3. Read tools belong to app_read only, write tools to app_write only
select ok(
  has_function_privilege('app_read', 'api.ai_query(text, text, jsonb, text, integer)', 'EXECUTE')
  and not has_function_privilege('app_write', 'api.ai_query(text, text, jsonb, text, integer)', 'EXECUTE')
  and has_function_privilege('app_write', 'api.ai_add(text, text, jsonb)', 'EXECUTE')
  and not has_function_privilege('app_read', 'api.ai_add(text, text, jsonb)', 'EXECUTE')
  and not has_function_privilege('app_public', 'api.ai_describe(text)', 'EXECUTE')
  and not has_function_privilege('anon', 'api.ai_describe(text)', 'EXECUTE')
  and not has_function_privilege('authenticated', 'api.ai_undo(text, bigint)', 'EXECUTE'),
  'read tools: app_read only; write tools: app_write only; nobody else');

-- Two rows to read, added by the database owner, and one staff owner who uses the tools
insert into app_private.sample_items (title) values ('first'), ('second');
select app_private.bootstrap_owner('owner@example.com', 'Test Owner');

-- ===== As the AI's read role =====
set local role app_read;

-- 4. describe lists the test table
select is(api.ai_describe('owner@example.com') -> 0 ->> 'table', 'sample_items', 'describe: lists sample_items');

-- 5. query reads rows through the view
select is(jsonb_array_length(api.ai_query('owner@example.com', 'sample_items')), 2, 'query: reads the 2 rows');

-- 6. query with a filter
select is(api.ai_query('owner@example.com', 'sample_items', '{"title":"second"}') -> 0 ->> 'title', 'second', 'query: a filter works');

-- 7. C3: the key table can't be read (not on the list)
select throws_ok($$ select api.ai_query('owner@example.com', 'service_accounts') $$, '42501', null, 'C3: reading the key table is refused');

-- 8. ...nor straight from the table
select throws_ok($$ select * from app_private.service_accounts $$, '42501', null, 'C3: the key table is closed to the read role');

-- 9. An unknown column in a filter is refused (no way to probe other columns)
select throws_ok($$ select api.ai_query('owner@example.com', 'sample_items', '{"secret":"x"}') $$, '42501', null, 'query: unknown columns are refused');

-- 10. The read role can't write
select throws_ok($$ select api.ai_add('owner@example.com', 'sample_items', '{"title":"x"}') $$, '42501', null, 'the read role cannot add');

reset role;

-- ===== As the AI's write role =====
set local role app_write;

-- 11. add, then edit, then undo the edit
select lives_ok($$ select set_config('t.add', api.ai_add('owner@example.com', 'sample_items', '{"title":"from AI","notes":"hello"}')::text, true) $$, 'add: a new row');
select lives_ok($$ select set_config('t.edit', api.ai_edit('owner@example.com', 'sample_items', current_setting('t.add')::jsonb ->> 'id', '{"done":true}')::text, true) $$, 'edit: change one column');
select lives_ok($$ select api.ai_undo('owner@example.com', (current_setting('t.edit')::jsonb ->> 'undo_id')::bigint) $$, 'undo: reverse the edit');

-- 14. Writing a column that isn't writable (here: id) is refused
select throws_ok($$ select api.ai_add('owner@example.com', 'sample_items', '{"id":999,"title":"x"}') $$, '42501', null, 'add: the id column is refused');

-- 15. Writing to a table that isn't on the list is refused
select throws_ok($$ select api.ai_add('owner@example.com', 'sample_form_submissions', '{"name":"x"}') $$, '42501', null, 'add: unlisted tables are refused');

-- 16. C3: dropping a table fails
select throws_ok($$ drop table app_private.sample_items $$, '42501', null, 'C3: dropping a table is refused');

-- 17. The write role can log a call but never read the log
select throws_ok($$ select count(*) from audit.ai_calls $$, '42501', null, 'the call log cannot be read');

reset role;

-- 18. After add -> edit -> undo, the row exists and is back to not done
select is(
  (select done from app_private.sample_items where id = (current_setting('t.add')::jsonb ->> 'id')::bigint),
  false, 'undo put the row back (done = false)');

select * from finish();
rollback;