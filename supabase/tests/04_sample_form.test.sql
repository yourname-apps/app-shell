-- Sample form: only app_public can add a row, nobody can read it through the API,
-- and bad input is refused by the database itself.
begin;
create extension if not exists pgtap with schema extensions;
select plan(9);

select has_function('api', 'submit_sample_form', array['text', 'text', 'text'],
  'the sample form function exists');

select function_privs_are('api', 'submit_sample_form', array['text', 'text', 'text'], 'app_public', array['EXECUTE'],
  'app_public may submit the form');
select function_privs_are('api', 'submit_sample_form', array['text', 'text', 'text'], 'anon', array[]::text[],
  'visitors who are not signed in may not call it directly');
select function_privs_are('api', 'submit_sample_form', array['text', 'text', 'text'], 'app_read', array[]::text[],
  'the read role may not submit');

select table_privs_are('app_private', 'sample_form_submissions', 'app_public', array[]::text[],
  'app_public has no rights on the table itself (it cannot read back)');

select is((select relrowsecurity from pg_class where oid = 'app_private.sample_form_submissions'::regclass), true,
  'row-level security is on');

-- pgTAP's own helper functions live in the extensions schema. Let app_public use them for this test only
-- (the whole file ends with rollback, so these grants never stay).
grant usage on schema extensions to app_public;
do $$ declare f regprocedure; begin for f in select p.oid::regprocedure from pg_proc p join pg_depend d on d.classid = 'pg_proc'::regclass and d.objid = p.oid and d.deptype = 'e' join pg_extension e on e.oid = d.refobjid and e.extname = 'pgtap' loop execute format('grant execute on function %s to app_public', f); end loop; end $$;  -- only pgTAP's own functions; newer images keep Supabase-internal functions in extensions that may not be granted

-- Act as the public role, exactly like the API Worker will
set local role app_public;
select lives_ok($$ select api.submit_sample_form('Test Person', 'Test@Example.com', 'Hello') $$,
  'app_public can submit a valid form');
select throws_ok($$ select api.submit_sample_form('Test Person', 'not-an-email', 'Hello') $$, '23514', null,
  'an invalid email is refused by the database');
reset role;

select is((select count(*)::int from app_private.sample_form_submissions where email = 'test@example.com'), 1,
  'exactly one row was saved, with the email lower-cased');

select * from finish();
rollback;
