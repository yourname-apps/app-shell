-- S8: linked accounts reach only as far as an active link allows; an ended link stops at once.
-- S10: delete waits for an admin, then leaves nothing of the customer but the admin-only
--      archive (name + email); an export holds no one else's data.
begin;
create extension if not exists pgtap with schema extensions;
select plan(42);

do $$ declare f regprocedure; begin for f in select p.oid::regprocedure from pg_proc p join pg_depend d on d.classid = 'pg_proc'::regclass and d.objid = p.oid and d.deptype = 'e' join pg_extension e on e.oid = d.refobjid and e.extname = 'pgtap' loop execute format('grant execute on function %s to authenticated, app_public, app_admin', f); end loop; end $$;
grant usage on schema extensions to authenticated, app_public, app_admin;

-- Three customers and an owner (rolled back at the end)
insert into auth.users (id, aud, role, email, raw_user_meta_data) values
  ('aaaaaaaa-0000-4000-8000-0000000000a1', 'authenticated', 'authenticated', 'ana@example.com', '{"kind":"customer","name":"Ana","lang":"es"}'),
  ('bbbbbbbb-0000-4000-8000-0000000000b2', 'authenticated', 'authenticated', 'ben@example.com', '{"kind":"customer","name":"Ben"}'),
  ('cccccccc-0000-4000-8000-0000000000c3', 'authenticated', 'authenticated', 'cy@example.com',  '{"kind":"customer","name":"Cy"}');
select app_private.bootstrap_owner('owner@example.com', 'Olivia Owner');
select api.customer_event('aaaaaaaa-0000-4000-8000-0000000000a1', 'signin', true, 'US');

-- 1. Who may call what
select ok(has_function_privilege('authenticated', 'api.my_members()', 'EXECUTE')
      and has_function_privilege('authenticated', 'api.request_delete()', 'EXECUTE')
      and not has_function_privilege('authenticated', 'api.link_invite(uuid, text, boolean, boolean, boolean)', 'EXECUTE')
      and not has_function_privilege('authenticated', 'api.signup_attempt(text)', 'EXECUTE')
      and not has_function_privilege('authenticated', 'api.admin_delete_now(text, bigint)', 'EXECUTE')
      and has_function_privilege('app_public', 'api.link_invite(uuid, text, boolean, boolean, boolean)', 'EXECUTE')
      and not has_function_privilege('app_public', 'api.my_members()', 'EXECUTE')
      and has_function_privilege('app_admin', 'api.admin_delete_now(text, bigint)', 'EXECUTE')
      and not has_function_privilege('anon', 'api.my_members()', 'EXECUTE')
      and not has_table_privilege('authenticated', 'app_private.members', 'SELECT')
      and not has_table_privilege('app_admin', 'app_private.deleted_customers', 'SELECT')
      and not has_table_privilege('app_public', 'app_private.deleted_customers', 'SELECT'),
  'customers, the API Worker and the admin kit each reach only their own functions; no role reads the tables');

-- ===== Ana adds a member =====
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaaaaaa-0000-4000-8000-0000000000a1","role":"authenticated"}', true);
select set_config('t.leo', api.member_add('Leo', 'Leo@Example.com', 2015) ->> 'id', true);
select is(jsonb_array_length(api.my_members()), 1, 'a guardian sees the member she added');
select is(api.my_members() -> 0 ->> 'email', 'leo@example.com', 'the member''s optional email is stored in lower case');
select throws_ok($$ select api.member_add('Mia', null, 1800) $$, '22023', null, 'a birth year out of range is refused');
select throws_ok($$ select api.member_add('', null, null) $$, '22023', null, 'an empty name is refused');

-- ===== Ben, who has no link to Leo =====
select set_config('request.jwt.claims', '{"sub":"bbbbbbbb-0000-4000-8000-0000000000b2","role":"authenticated"}', true);
select is(api.my_members(), '[]'::jsonb, 'S8: a customer can''t see a member he isn''t linked to');
select throws_ok(format('select api.member_update(%L, %L)', current_setting('t.leo'), 'hacked'), '42501', null,
  'S8: he can''t change that member');
select throws_ok(format('select api.member_remove(%L)', current_setting('t.leo')), '42501', null,
  'S8: he can''t remove that member');
select throws_ok($$ select count(*) from app_private.members $$, '42501', null, 'S8: the members table itself is closed');

-- ===== Invites (the API Worker sends them) =====
reset role;
set local role app_public;
select is(api.link_invite('aaaaaaaa-0000-4000-8000-0000000000a1', 'BEN@example.com', true, false, false) -> 'notify' ->> 'email',
  'ben@example.com', 'an invite to an existing customer tells the Worker whom to email');
select is(api.link_invite('aaaaaaaa-0000-4000-8000-0000000000a1', 'nobody@example.com', true, false, false) ->> 'found',
  'false', 'an invite to an unknown address says "no account" (user decision: catch typos)');
select throws_ok($$ select api.link_invite('aaaaaaaa-0000-4000-8000-0000000000a1', 'cy@example.com', false, false, false) $$,
  '22023', null, 'an invite must allow something');

reset role;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaaaaaa-0000-4000-8000-0000000000a1","role":"authenticated"}', true);
select is((select count(*)::int from jsonb_array_elements(api.my_links()) x
            where x ->> 'direction' = 'out' and x ->> 'status' = 'pending'), 1,
  'only the invite to a real account exists; "no account" creates nothing');

-- The daily cap: after 10 "no account" answers, every invite is refused (found or not), so it can't be used to keep checking
reset role;
set local role app_public;
select api.link_invite('aaaaaaaa-0000-4000-8000-0000000000a1', 'miss' || g || '@example.com', true, false, false) from generate_series(2, 10) g;
select throws_ok($$ select api.link_invite('aaaaaaaa-0000-4000-8000-0000000000a1', 'miss11@example.com', true, false, false) $$,
  '54000', null, 'the 11th "no account" lookup of the day is refused');
select throws_ok($$ select api.link_invite('aaaaaaaa-0000-4000-8000-0000000000a1', 'cy@example.com', true, false, false) $$,
  '54000', null, 'after the cap, an invite to a real account is refused too (the answer reveals nothing)');
reset role;
update app_private.customer_profiles set invite_misses = 0 where user_id = 'aaaaaaaa-0000-4000-8000-0000000000a1';   -- next day
set local role authenticated;

-- ===== Ben answers =====
select set_config('request.jwt.claims', '{"sub":"bbbbbbbb-0000-4000-8000-0000000000b2","role":"authenticated"}', true);
select is((select x ->> 'name' from jsonb_array_elements(api.my_links()) x where x ->> 'direction' = 'in'), 'Ana',
  'the invited adult sees who invited him');
select set_config('t.link', (select x ->> 'id' from jsonb_array_elements(api.my_links()) x where x ->> 'direction' = 'in'), true);
reset role;
select ok(not app_private.adult_right('aaaaaaaa-0000-4000-8000-0000000000a1', 'bbbbbbbb-0000-4000-8000-0000000000b2', 'view'),
  'S8: an adult link gives nothing until the other side accepts');
set local role authenticated;
select is(api.link_respond(current_setting('t.link')::uuid, true) ->> 'status', 'active', 'he accepts');
reset role;
select ok(app_private.adult_right('aaaaaaaa-0000-4000-8000-0000000000a1', 'bbbbbbbb-0000-4000-8000-0000000000b2', 'view')
      and not app_private.adult_right('aaaaaaaa-0000-4000-8000-0000000000a1', 'bbbbbbbb-0000-4000-8000-0000000000b2', 'manage'),
  'S8: once accepted, the link allows exactly what it says (view, not manage)');
set local role authenticated;
select lives_ok(format('select api.link_end(%L)', current_setting('t.link')), 'either side can end the link');
reset role;
select ok(not app_private.adult_right('aaaaaaaa-0000-4000-8000-0000000000a1', 'bbbbbbbb-0000-4000-8000-0000000000b2', 'view'),
  'S8: an ended link stops access at once');

-- An invite that expired can't be accepted
set local role app_public;
select api.link_invite('aaaaaaaa-0000-4000-8000-0000000000a1', 'cy@example.com', true, false, false);
reset role;
update app_private.links set expires_at = now() - interval '1 minute' where target_user = 'cccccccc-0000-4000-8000-0000000000c3';
select set_config('t.cy', (select id::text from app_private.links where target_user = 'cccccccc-0000-4000-8000-0000000000c3'), true);
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"cccccccc-0000-4000-8000-0000000000c3","role":"authenticated"}', true);
select throws_ok(format('select api.link_respond(%L, true)', current_setting('t.cy')), 'P0002', null,
  'an invite older than 7 days can''t be accepted');

-- ===== Ana downloads her data =====
select set_config('request.jwt.claims', '{"sub":"aaaaaaaa-0000-4000-8000-0000000000a1","role":"authenticated"}', true);
select ok(api.my_export() -> 'account' ->> 'email' = 'ana@example.com'
      and jsonb_array_length(api.my_export() -> 'members') = 1
      and jsonb_array_length(api.my_export() -> 'history') = 1,
  'S10: the export holds her account, her member and her history');
select ok(api.my_export()::text not ilike '%ben%' and api.my_export()::text not ilike '%cy@%'
      and api.my_export()::text not ilike '%bbbbbbbb%',
  'S10: the export holds no one else''s name, email or id');

-- ===== "Someone tried to sign up with your address" =====
reset role;
set local role app_public;
select is(api.signup_attempt('ANA@example.com') -> 'notify' ->> 'lang', 'es', 'a sign-up with a taken address notifies the owner, in her language');
select is(api.signup_attempt('ana@example.com') -> 'notify', 'null'::jsonb, 'at most one such email an hour');
select is(api.signup_attempt('new@example.com') -> 'notify', 'null'::jsonb, 'an unknown address notifies no one');

-- ===== Ana asks to delete her account =====
reset role;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaaaaaa-0000-4000-8000-0000000000a1","role":"authenticated"}', true);
select lives_ok($$ select api.request_delete() $$, 'a customer asks to delete her account');
select throws_ok($$ select api.my_members() $$, '42501', null, 'a locked account can''t use anything');
select is(api.me() ->> 'status', 'locked', 'her status says locked (the Worker signs her out)');

reset role;
set local role app_admin;
select is((select r ->> 'email' from jsonb_array_elements(api.admin_delete_requests('owner@example.com') -> 'requests') r), 'ana@example.com',
  'the admin kit lists the request');
select set_config('t.req', (select r ->> 'id' from jsonb_array_elements(api.admin_delete_requests('owner@example.com') -> 'requests') r), true);
select throws_ok(format('select api.admin_delete_now(%L, %s)', 'owner@example.com', current_setting('t.req')), '22023', null,
  '"Delete now" is refused inside the 3-day restore window');
select is(api.admin_delete_restore('owner@example.com', current_setting('t.req')::bigint) ->> 'email', 'ana@example.com',
  'the admin restores within 3 days');
reset role;
select is((select status from app_private.customer_profiles where user_id = 'aaaaaaaa-0000-4000-8000-0000000000a1'), 'active',
  'a restored account is active again');

-- She asks again; 4 days later restore is closed and the admin deletes
set local role authenticated;
select api.request_delete();
reset role;
update app_private.delete_requests set requested_at = now() - interval '4 days' where user_id = 'aaaaaaaa-0000-4000-8000-0000000000a1';
set local role app_admin;
select throws_ok(format('select api.admin_delete_restore(%L, %s)', 'owner@example.com', current_setting('t.req')), '22023', null,
  'restore is refused after 3 days');
select is(api.admin_delete_now('owner@example.com', current_setting('t.req')::bigint) ->> 'email', 'ana@example.com',
  'the admin deletes after 3 days');
reset role;

-- S10: nothing of Ana is left but the archive
select is((select count(*)::int from auth.users where id = 'aaaaaaaa-0000-4000-8000-0000000000a1')
        + (select count(*)::int from app_private.customer_profiles where user_id = 'aaaaaaaa-0000-4000-8000-0000000000a1')
        + (select count(*)::int from app_private.members where name = 'Leo')
        + (select count(*)::int from app_private.links where holder = 'aaaaaaaa-0000-4000-8000-0000000000a1'
                                                       or target_user = 'aaaaaaaa-0000-4000-8000-0000000000a1')
        + (select count(*)::int from audit.customer_auth where user_id = 'aaaaaaaa-0000-4000-8000-0000000000a1'), 0,
  'S10: her sign-in, profile, member, links and history are gone');
select is((select count(*)::int from audit.log
            where user_id = 'aaaaaaaa-0000-4000-8000-0000000000a1'
               or coalesce(old_row::text, '') || coalesce(new_row::text, '') ~* '(aaaaaaaa-0000-4000-8000-0000000000a1|ana@example|"Leo"|leo@example)'), 0,
  'S10: no audit line holds her id, her email or her member''s details');
select is((select name || ' ' || email from app_private.deleted_customers), 'Ana ana@example.com',
  'S10 (accepted risk): only name and email stay, in the admin-only archive');

-- ===== Daily housekeeping: automatic delete at 30 days, archive cleared after 2 years =====
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"bbbbbbbb-0000-4000-8000-0000000000b2","role":"authenticated"}', true);
select api.request_delete();
reset role;
update app_private.delete_requests set requested_at = now() - interval '31 days' where user_id = 'bbbbbbbb-0000-4000-8000-0000000000b2';
update app_private.deleted_customers set purge_after = now() - interval '1 day' where email = 'ana@example.com';
set local role app_public;
select ok((select (d ->> 'auto_deleted')::int = 1 and (d ->> 'archive_purged')::int = 1 and d -> 'tell' -> 0 ->> 'email' = 'ben@example.com'
             from (select api.daily_maintenance() as d) x),
  'the daily run deletes a request left 30 days and clears archive entries past 2 years');
reset role;
select is((select count(*)::int from auth.users where id = 'bbbbbbbb-0000-4000-8000-0000000000b2'), 0, 'the forgotten request was deleted');

-- The same address can sign up again, as a new empty account
insert into auth.users (id, aud, role, email, raw_user_meta_data) values
  ('dddddddd-0000-4000-8000-0000000000d4', 'authenticated', 'authenticated', 'ana@example.com', '{"kind":"customer","name":"Ana"}');
select is((select count(*)::int from app_private.links where holder = 'dddddddd-0000-4000-8000-0000000000d4'), 0,
  'a fresh sign-up with the same email starts empty');

select * from finish();
rollback;
