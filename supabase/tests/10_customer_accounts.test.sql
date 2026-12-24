-- S7: a customer reaches only their own profile and history. S9/S11 support: history
-- records events without secrets, and only the API Worker's role can add to it.
begin;
create extension if not exists pgtap with schema extensions;
select plan(16);

do $$ declare f regprocedure; begin for f in select p.oid::regprocedure from pg_proc p join pg_depend d on d.classid = 'pg_proc'::regclass and d.objid = p.oid and d.deptype = 'e' join pg_extension e on e.oid = d.refobjid and e.extname = 'pgtap' loop execute format('grant execute on function %s to authenticated, app_public', f); end loop; end $$;
grant usage on schema extensions to authenticated, app_public;

-- Two customers and one service account (rolled back at the end)
insert into auth.users (id, aud, role, email, raw_user_meta_data) values
  ('aaaaaaaa-0000-4000-8000-000000000001', 'authenticated', 'authenticated', 'ana@example.com',  '{"kind":"customer","name":"Ana","lang":"es"}'),
  ('bbbbbbbb-0000-4000-8000-000000000002', 'authenticated', 'authenticated', 'ben@example.com',  '{"kind":"customer","name":"<b>Ben</b>"}'),
  ('cccccccc-0000-4000-8000-000000000003', 'authenticated', 'authenticated', 'svc@example.com',  '{}');

-- 1-3. Profiles are made at sign-up for customers only
select is((select display_name || '/' || lang from app_private.customer_profiles where user_id = 'aaaaaaaa-0000-4000-8000-000000000001'),
          'Ana/es', 'sign-up makes a customer profile with name and language');
select is((select lang from app_private.customer_profiles where user_id = 'bbbbbbbb-0000-4000-8000-000000000002'),
          'en', 'language defaults to English');
select is((select count(*)::int from app_private.customer_profiles where user_id = 'cccccccc-0000-4000-8000-000000000003'),
          0, 'staff and service accounts get no customer profile');

-- 4. Who may call what
select ok(has_function_privilege('authenticated', 'api.me()', 'EXECUTE')
          and has_function_privilege('authenticated', 'api.me_update(text, text)', 'EXECUTE')
          and not has_function_privilege('anon', 'api.me()', 'EXECUTE')
          and not has_function_privilege('authenticated', 'api.customer_event(uuid, text, boolean, text)', 'EXECUTE')
          and has_function_privilege('app_public', 'api.customer_event(uuid, text, boolean, text)', 'EXECUTE')
          and not has_function_privilege('app_read', 'api.customer_event(uuid, text, boolean, text)', 'EXECUTE'),
  'customers call only me / me_update; only the API Worker role records events');

-- 5-6. The API Worker records history (and can't read it)
set local role app_public;
select lives_ok($$ select api.customer_event('aaaaaaaa-0000-4000-8000-000000000001', 'signin', true, 'US');
                   select api.customer_event('bbbbbbbb-0000-4000-8000-000000000002', 'signin', false, 'MX');
                   select api.customer_event(null, 'signin', false, 'not-a-country') $$,
  'the API Worker records sign-in events');
select throws_ok($$ select count(*) from audit.customer_auth $$, '42501', null, 'the API Worker cannot read the history');
reset role;
select is((select country from audit.customer_auth where user_id is null), null, 'an invalid country is dropped, never stored');

-- ===== Ana signed in =====
set local role authenticated;
select set_config('request.jwt.claim.sub', 'aaaaaaaa-0000-4000-8000-000000000001', true);
select set_config('request.jwt.claims', '{"sub":"aaaaaaaa-0000-4000-8000-000000000001","role":"authenticated"}', true);

-- 8-9. S7: her own profile and history only
select is(api.me() ->> 'name', 'Ana', 'S7: a customer reads her own profile');
select is((select string_agg(h ->> 'country', ',') from jsonb_array_elements(api.me() -> 'history') h),
          'US', 'S7: her history holds only her own events');
-- 10. S7: Ben's row is invisible to her, even reading the table directly
select is((select count(*)::int from app_private.customer_profiles), 1, 'S7: she can see exactly one profile, her own');
-- 11. S7: she can't change Ben
update app_private.customer_profiles set display_name = 'hacked' where user_id = 'bbbbbbbb-0000-4000-8000-000000000002';
-- 12. she can change herself, with checks
select is(api.me_update('Ana María', 'en') ->> 'name', 'Ana María', 'a customer changes her own name');
select throws_ok($$ select api.me_update('', null) $$, '22023', null, 'an empty name is refused');
select throws_ok($$ select api.me_update(null, 'fr') $$, '22023', null, 'an unknown language is refused');
-- 14. S7: she can't read the history table or call the history helper for someone else
select throws_ok($$ select count(*) from audit.customer_auth $$, '42501', null, 'S7: the history table itself is closed to customers');
select is(app_private.my_history('bbbbbbbb-0000-4000-8000-000000000002'), '[]'::jsonb,
          'S7: asking the history helper for another customer returns nothing');
reset role;
select is((select display_name from app_private.customer_profiles where user_id = 'bbbbbbbb-0000-4000-8000-000000000002'),
          '<b>Ben</b>', 'S7: Ben''s profile was not changed by Ana');

select * from finish();
rollback;
