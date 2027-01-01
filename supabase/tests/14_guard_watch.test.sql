-- D3, D4: what the phone alarms read, the test alarm, and the daily clean-up.
begin;
create extension if not exists pgtap with schema extensions;
select plan(13);
select pg_advisory_xact_lock(710010);   -- keep the real once-a-minute run out of this test
delete from app_private.guard_events;
update app_private.guard_state set mode = 'act', paused_until = null, locked_at = null;

select is(api.watch_poll() -> 'red_open', 'false'::jsonb, 'nothing open at first');
select alike(app_private.guard_test('red'), 'Test alarm written%', 'a red test alarm');
select is(api.watch_poll() -> 'red_open', 'true'::jsonb, 'red is open');
select is(api.watch_poll() -> 'orange_open', 'false'::jsonb, 'orange is not');
select ok((select locked_at is null from app_private.guard_state), 'a test alarm never locks, even in act mode');
select is(api.watch_poll() -> 'events' -> 0 ->> 'code', 'test_alarm', 'it waits to be sent');
update app_private.guard_events set at = now() - interval '25 hours';
select is(api.watch_poll() -> 'red_open', 'false'::jsonb, 'after a day a red alarm closes by itself');
update app_private.guard_state set locked_at = now() - interval '3 days';
select is(api.watch_poll() -> 'red_open', 'true'::jsonb, 'while locked it stays open, however long');
update app_private.guard_state set locked_at = null;
select throws_ok($$ select app_private.guard_test('yellow') $$, '22023', 'use red or orange', 'only red or orange');

create temp table t on commit drop as select gen_random_uuid() svc, gen_random_uuid() cust;
insert into auth.users (id, email) select svc, 'svc14@example.com' from t union all select cust, 'cust14@example.com' from t;
insert into app_private.service_accounts (user_id, db_role, purpose) select svc, 'app_watch', 'test' from t;
insert into auth.sessions (id, user_id, created_at, updated_at)
  select gen_random_uuid(), svc, now() - interval '2 days', now() from t union all select gen_random_uuid(), svc, now(), now() from t
  union all select gen_random_uuid(), cust, now() - interval '2 days', now() from t;
select app_private.guard_sessions();
select is((select count(*)::int from auth.sessions s, t where s.user_id = t.svc), 1, 'a server keeps only its fresh sign-in');
select is((select count(*)::int from auth.sessions s, t where s.user_id = t.cust), 1, 'a customer''s old sign-in is not touched');

select ok(not has_function_privilege('app_watch', 'app_private.guard_test(text)', 'EXECUTE') and not has_function_privilege('app_admin', 'app_private.guard_test(text)', 'EXECUTE'),
  'no API role can send a test alarm');
select ok(has_function_privilege('app_watch', 'api.watch_poll()', 'EXECUTE') and not has_function_privilege('app_read', 'api.watch_poll()', 'EXECUTE')
  and not has_function_privilege('authenticated', 'api.watch_poll()', 'EXECUTE'), 'only the watch reads the alarms');
select * from finish();
rollback;
